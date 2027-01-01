/**
 *  PROJECT Shangri-La Network
 *    @file 3_run.c
 *   @brief TEST 3 — Runs.
 *  @author Christophe Yves Marie Auguste Hannosset
 *    @date 2027/01/01
 * @version 1.0
 * ------------------------------------------------------
 * @section License
 * Copyright 2027 Christophe Yves Marie Auguste Hannosset
 * --------------------------------------------------------------------------------------------------------------------------------------
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at: http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and limitations under the License.
 * ---------------------------------------------------------------------------------------------------------------------------------------
 **/
#include "benchmark.h"

/**
 *	What: counts the transitions between adjacent bits and compares the count against what a fair coin would produce.
 *	WHY: long runs or too-frequent flips expose structure the balance test cannot see.
 *	Statistic: V_n(obs) = 1 + the number of adjacent bit changes.
 *	P-value: erfc of the normalized deviation from the expected transition count, p = erfc( |V_n - 2 n pi (1 - pi)| / (2 sqrt(2n) pi (1 - pi)) ).
 *	CAVEAT: the test only means something when the sequence is balanced — |pi - 1/2| must stay below tau = 2/sqrt(n);
 *		an unbalanced sequence fails the precondition and returns the skip marker (-1.0).
 *	CAVEAT: erfc(z) is the regularized upper incomplete gamma with shape 1/2 evaluated at z^2.
 *		Using igamc(1, z) instead returns e^-z — a different distribution entirely: at z = 1 it gives 0.368 where the correct value is 0.157, so the test passes about twice as often as it should.
 */


 /**
  *	What: scores one bit sequence for its transition count, returning the p-value — or the skip marker (-1.0) when the balance precondition is broken.
  *	WHY: the eval loop needs one number per sample to judge the cipher's output against.
  */
static double nist_runs( const uint8_t *const bits , const size_t n_bits )
{
	/* the model needs at least 100 bits to be meaningful */
	if( n_bits < 100 )
		return -1.0;

	const double n = (double)n_bits;

	/* pi = proportion of ones */
	size_t ones = 0;
	for( size_t i = 0; i < n_bits; i++ )
		ones += get_bit( bits , i );
	const double pi = (double)ones / n;

	/* prerequisite: reject outright if the sequence is too unbalanced */
	const double tau = 2.0 / sqrt( n );
	if( fabs( pi - 0.5 ) >= tau )
	{
		trace_fmt( ",monobit precondition failed (pi=%.6f)  SKIP\n" , pi );
		return -1.0;
	}

	/* V_n(obs): starts at 1, incremented for every adjacent bit change */
	size_t v_n = 1;
	int prev = get_bit( bits , 0 );
	for( size_t i = 1; i < n_bits; i++ )
	{
		const int cur = get_bit( bits , i );
		if( cur != prev )
			v_n++;
		prev = cur;
	}

	const double numerator = fabs( (double)v_n - 2.0 * n * pi * (1.0 - pi) );
	const double denominator = 2.0 * sqrt( 2.0 * n ) * pi * (1.0 - pi);
	trace_fmt( "num=%.4f, denom=%.4f, PI=%.6f" , numerator , denominator , pi );

	return nist_erfc( numerator / denominator );
}

/**
 *	What: runs the runs test on every cipher's sample, one after another.
 *	WHY: maintain the battery loop — every test in this battery follows the same round.
 */
bool eval_runs_consecutive_bits( const struct NistTestParams param , const eval_type type )
{
	const struct nist_context *const ctx = nist_init( param , type );

	uint16_t count = 0;
	while( ctx->keepon && count < ctx->num_tests * 40 )
	{
		gen_input( ctx );

		for( int i = 0 ; cipher_names[i] != NULL ; i++ )
		{
			if( rand_encode( i , ctx ) )
			{
				const double p_value = nist_runs( ctx->enc_text , ctx->total_bits );

				eval_result( i , p_value , ctx );
			}
		}
	}

	return nist_free( ctx );
}