/**
 *  PROJECT Shangri-La Network
 *    @file 2_block_frequency.c
 *   @brief TEST 2 — Block Frequency (M = 10000 bits).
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
 *	What: checks that the proportion of ones stays near one half inside every block of M bits — not only over the whole sequence.
 *	WHY: local imbalance can hide behind a balanced total; this test sees drift the whole-sequence test cannot. 
 *	Statistic: chi-squared over the per-block deviations. P-value: incomplete gamma (igamc) with N/2 degrees of freedom.
 */


 /**
  *	What: scores the per-block balance of one bit sequence — or returns the skip marker when the sequence is too short for even one block.
  *	WHY: the eval loop needs one number per sample to judge the cipher's output against.
  */
static double nist_block_frequency( const uint8_t *const epsilon , const size_t n_bits )
{
	const size_t M = 10000;
	const size_t N = n_bits / M;
	
	if( N < 1 )		/* or N < 100 per spec's minimum-blocks recommendation */
		return -1.0;

	double sum = 0.0;
	for( int i = 0; i < N; i++ )
	{
		int blockSum = 0;
		for( int j = 0; j < M; j++ )
			blockSum += epsilon[j + i * M];
		const double pi = (double)blockSum / (double)M;
		const double v = pi - 0.5;
		sum += v * v;
	}
	const double chi_squared = 4.0 * M * sum;
	const double p_value = nist_igamc( N / 2.0 , chi_squared / 2.0 );
	trace_fmt( ", N=%zu, M=%zu, chi2=%.4f" ,N , M , chi_squared );
	
	return p_value;
}

/**
 *	What: runs the block-frequency test on every cipher's sample, one after another.
 *	WHY: maintain the battery loop — every test in this battery follows the same round.
 */
bool eval_block_frequency( const struct NistTestParams param , const eval_type type )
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
				const double p_value = nist_block_frequency( ctx->epsilon , ctx->total_bits );

				eval_result( i , p_value , ctx );
			}
		}
	}

	return nist_free( ctx );
}