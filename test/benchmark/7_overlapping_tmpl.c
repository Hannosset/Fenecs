/**
 *  PROJECT Shangri-La Network
 *    @file 7_overlapping_tmpl.c
 *   @brief TEST 7 — Overlapping Template Matching (all-ones template, m = 9).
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
 *  What: counts, per block, how often a run of nine consecutive ones ends — a run of m+k ones counts k+1 times,
 *  one per position past the ninth. WHY: score whether the cipher leaves runs of ones clustered more than chance would produce.
 *	Statistic: chi-squared over six categories of blocks by their match count, with the Hamano-Kaneko category probabilities.
 *	P-value: incomplete gamma (igamc) with 5/2 degrees of freedom.
 *  CAVEAT: this test reads the packed ciphertext buffer (ctx->enc_text) and unpacks bits itself — unlike tests 1, 2, 4 and 6, which read the pre-unpacked ctx->epsilon buffer.
 */

 /**
  *	What: runs the overlapping-template test on every cipher's sample, one after another.
  *	WHY: maintain the battery loop — every test in this battery follows the same round.
  *  NOTE: the sequence must hold at least 72 blocks of 1032 bits — below that the expected smallest category holds fewer than 10 blocks and the skip marker is returned.
  */
bool eval_overlapping_template( const struct NistTestParams param , const eval_type type )
{
	const struct nist_context *const ctx = nist_init( param , type );

	// Fixed NIST parameters
	const int m = 9;          // template length (all 1s)
	const int M = 1032;       // block size in bits
	const int K = 5;         // degrees of freedom

	// Accurate pi values from Hamano & Kaneko
	const double pi[6] = {
		0.364091,
		0.185659,
		0.139381,
		0.100571,
		0.0704323,
		0.139866
	};

	uint16_t count = 0;
	while( ctx->keepon && count < ctx->num_tests * 40 )
	{
		gen_input( ctx );

		for( int i = 0 ; cipher_names[i] != NULL ; i++ )
		{
			if( rand_encode( i , ctx ) )
			{
				const int N = ((int)ctx->total_bits / M);        // number of blocks
				if( N < 72 )	/* N·pi_min ~ 10 at the smallest expected cell */
				{
					eval_result( i , -1.0 , ctx );
					continue;
				}
				int v[6] = { 0 };  // Counters for each category

				// Process each block
				for( int blk = 0; blk < N; blk++ )
				{
					int W = 0;  // Number of template matches
					int run = 0;

					// Check each bit in the block
					for( int j = 0; j < M; j++ )
					{
						// Calculate byte and bit position
						int byte_pos = (blk * M + j) / 8;
						int bit_pos = 7 - ((blk * M + j) % 8);

						// Check if position is within bounds
						if( byte_pos >= ctx->enc_len ) break;

						int bit = (ctx->enc_text[byte_pos] >> bit_pos) & 1;

						if( bit == 1 )
						{
							run++;
							if( run >= m ) W++;
						}
						else
						{
							run = 0;
						}
					}

					// Categorize W
					if( W <= 0 ) v[0]++;
					else if( W == 1 ) v[1]++;
					else if( W == 2 ) v[2]++;
					else if( W == 3 ) v[3]++;
					else if( W == 4 ) v[4]++;
					else v[5]++;
				}

				// Calculate chi-squared
				double chi2 = 0.0;
				for( int k = 0; k < 6; k++ )
				{
					double exp_count = N * pi[k];
					double diff = v[k] - exp_count;
					chi2 += diff * diff / exp_count;
				}
				trace_fmt( ", chi2=%.4f" , chi2 );
				const double p_value = nist_igamc( K / 2.0 , chi2 / 2.0 );
				eval_result( i , p_value , ctx );
			}
		}
	}

	return nist_free( ctx );
}
