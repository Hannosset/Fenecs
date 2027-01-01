/**
 *  PROJECT Shangri-La Network
 *    @file 4_longest_run.c
 *   @brief TEST 4 — Longest Run of Ones in a Block.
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
 *	What: checks that the longest streak of ones inside each block matches what chance produces, block size and category count depending on the sequence length.
 *	WHY: a cipher that produces runs of ones of unnatural length shows periodic or clumping behavior here.
 *	Statistic: chi-squared over the counts of blocks falling in each longest-run category;
 *		block size M and category count K follow the spec: n < 6272 gives M = 8, K = 3; n < 750000 gives M = 128, K = 5; n >= 750000 gives M = 10000, K = 6.
 *		the lowest category catches blocks with the shortest runs, the top category catches runs at or above the spec's threshold.
 *	P-value: incomplete gamma (igamc) with K/2 degrees of freedom.
 */

static const double lr_pi_8[4] = { 0.2148 , 0.3672 , 0.2305 , 0.1875 };
static const double lr_pi_128[6] = { 0.1174 , 0.2430 , 0.2493 , 0.1752 , 0.1027 , 0.1124 }; 
static const double lr_pi_10000[7] = { 0.0882 , 0.2092 , 0.2483 , 0.1933 , 0.1208 , 0.0675 , 0.0727 };

/**
 *	What: scores one bit sequence by how its longest runs of ones distribute across categories — or returns the skip marker when the sequence is too short for the smallest block size.
 *	WHY: the eval loop needs one number per sample to judge the cipher's output against.
 */
static double longest_runs_of_one( const uint8_t *const epsilon , const size_t n_bits )
{
	double	pi[7];
	int	K , M , V[7];

	if( n_bits < 128 )
		return -1.0;
	if( n_bits < 6272 )
	{
		K = 3;
		M = 8;
		V[0] = 1; V[1] = 2; V[2] = 3; V[3] = 4;
		pi[0] = 0.21484375;
		pi[1] = 0.3671875;
		pi[2] = 0.23046875;
		pi[3] = 0.1875;
	}
	else if( n_bits < 750000 )
	{
		K = 5;
		M = 128;
		V[0] = 4; V[1] = 5; V[2] = 6; V[3] = 7; V[4] = 8; V[5] = 9;
		pi[0] = 0.1174035788;
		pi[1] = 0.242955959;
		pi[2] = 0.249363483;
		pi[3] = 0.17517706;
		pi[4] = 0.102701071;
		pi[5] = 0.112398847;
	}
	else
	{
		K = 6;
		M = 10000;
		V[0] = 10; V[1] = 11; V[2] = 12; V[3] = 13; V[4] = 14; V[5] = 15; V[6] = 16;
		pi[0] = 0.0882;
		pi[1] = 0.2092;
		pi[2] = 0.2483;
		pi[3] = 0.1933;
		pi[4] = 0.1208;
		pi[5] = 0.0675;
		pi[6] = 0.0727;
	}

	unsigned int	nu[7] = { 0, 0, 0, 0, 0, 0, 0 };

	const size_t N = n_bits / M;
	for( int i = 0; i < N; i++ )
	{
		size_t v_n_obs = 0;
		size_t run = 0;
		for( int j = 0; j < M; j++ )
		{
			if( epsilon[i * M + j] == 1 )
			{
				run++;
				if( run > v_n_obs )
					v_n_obs = run;
			}
			else
				run = 0;
		}
		if( v_n_obs < V[0] )
			nu[0]++;
		for( int j = 0; j <= K; j++ )
		{
			if( v_n_obs == V[j] )
				nu[j]++;
		}
		if( v_n_obs > V[K] )
			nu[K]++;
	}

	double chi2 = 0.0;
	for( int i = 0; i <= K; i++ )
		chi2 += ((nu[i] - N * pi[i]) * (nu[i] - N * pi[i])) / (N * pi[i]);

	const double p_value = nist_igamc( (double)(K / 2.0) , chi2 / 2.0 );
	trace_fmt( ", N=%zu, K=%d, chi2=%.4f" , N , K , chi2 );

	return p_value;
}

/**
 *	What: runs the longest-run test on every cipher's sample, one after another.
 *	WHY: maintain the battery loop — every test in this battery follows the same round.
 */
bool eval_longest_runs_of_one( const struct NistTestParams param , const eval_type type )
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
				const double p_value = longest_runs_of_one( ctx->epsilon , ctx->total_bits );

				eval_result( i , p_value , ctx );
			}
		}
	}

	return nist_free( ctx );
}