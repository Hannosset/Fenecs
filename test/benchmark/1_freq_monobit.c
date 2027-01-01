/**
 *  PROJECT Shangri-La Network
 *    @file 1_freq_monobit.c
 *   @brief TEST 1 — Frequency (Monobit).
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
 *	What: checks that zeros and ones are equally likely across the whole bit sequence — the most basic property of a random-looking stream.
 *	WHY: a cipher that favors one bit value fails here first; this is the cheapest early alarm in the battery.
 *	Statistic: the proportion of ones against one half. P-value: the complementary error function of the normalized deviation.
 */


 /**
  *	What: scores one bit sequence for balance, returning the p-value — the chance a fair coin deviates at least this much.
  *	WHY: the eval loop needs one number per sample to judge the cipher's output against.
  */
double nist_monobit( const uint8_t *const epsilon , const size_t n_bits )
{
	const double	sqrt2 = 1.41421356237309504880;

	double sum = 0;
	for( int i = 0; i < n_bits; i++ )
		sum += 2.0 * epsilon[i] - 1;
	const double s_obs = fabs( sum ) / sqrt( (double)n_bits );
	const double f = s_obs / sqrt2;
	const double p_value = nist_erfc( f );
	trace_fmt( ",sum=%.0f, s_obs=%.4f" , sum , s_obs);
	return p_value;
}

/**
 *	What: runs the balance test on every cipher's sample, one after another.
 *	WHY: maintain the battery loop — every test in this battery follows the same round.
 */
bool eval_frequency_monobit( const struct NistTestParams param , const eval_type type )
{
	const struct nist_context *const ctx = nist_init( param , type );

	uint16_t count = 0;
	while( ctx->keepon && count++ < ctx->num_tests * 40 )
	{
		gen_input( ctx );

		for( int i = 0 ; cipher_names[i] != NULL ; i++ )
		{
			if( rand_encode( i , ctx ) )
			{
				const double p_value = nist_monobit( ctx->epsilon , ctx->total_bits );

				eval_result( i , p_value , ctx );
			}
		}
	}

	return nist_free( ctx );
}