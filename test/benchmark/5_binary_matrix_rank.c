/**
 *  PROJECT Shangri-La Network
 *    @file 5_binary_matrix_rank.c
 *   @brief TEST 5 — Binary Matrix Rank (32x32 over GF(2)).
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
 *	What: cuts the sequence into disjoint 32x32 bit matrices and checks that their ranks distribute as linear independence in random bits predicts.
 *	WHY: repeated linear structure across the sequence shows up as missing full-rank matrices.
 *	Statistic: chi-squared over the counts of full-rank, rank-minus-one, and lower matrices, with 2 degrees of freedom.
 *	P-value: the 2-degrees-of-freedom chi-squared tail.
 */


 /**
  *	What: scores one bit sequence by the rank distribution of its 32x32 matrices — or returns the skip marker when the sequence holds no complete matrix.
  *	WHY: the eval loop needs one number per sample to judge the cipher's output against.
  */
static double test_rank( const uint8_t *const buf , const size_t n_bits )
{
	const size_t M_rows = 32 , M_cols = 32;
	const size_t block_bits = M_rows * M_cols;
	const size_t N = n_bits / block_bits;
	if( N == 0 )
		return -1.0;
	size_t Fm = 0 , Fm1 = 0 , Fr = 0;

	for( size_t i = 0; i < N; i++ )
	{
		uint32_t mat[32];
		int rank;
		for( size_t r = 0; r < 32; r++ )
		{
			uint32_t row = 0;
			for( size_t c = 0; c < 32; c++ )
			{
				size_t bit_idx = i * block_bits + r * 32 + c;
				if( get_bit( buf , bit_idx ) )
					row |= (1u << (31 - c));
			}
			mat[r] = row;
		}
		rank = 0;

		for( size_t c = 0; c < 32 && rank < 32; c++ )
		{
			int pivot = -1;
			for( size_t r = rank; r < 32; r++ )
			{
				if( mat[r] & (1u << (31 - c)) )
				{
					pivot = (int)r;
					break;
				}
			}
			if( pivot < 0 ) continue;
			{
				uint32_t tmp = mat[rank];
				mat[rank] = mat[pivot];
				mat[pivot] = tmp;
			}
			for( size_t r = 0; r < 32; r++ )
			{
				if( r != rank && (mat[r] & (1u << (31 - c))) )
					mat[r] ^= mat[rank];
			}
			rank++;
		}
		if( rank == 32 )
			Fm++;
		else if( rank == 31 )
			Fm1++;
		else
			Fr++;
	}

	const double p32 = 0.2888 , p31 = 0.5776 , pr = 0.1336;
	double chi_sq;
	chi_sq = ((double)Fm - (double)N * p32) * ((double)Fm - (double)N * p32) / ((double)N * p32);
	chi_sq += ((double)Fm1 - (double)N * p31) * ((double)Fm1 - (double)N * p31) / ((double)N * p31);
	chi_sq += ((double)Fr - (double)N * pr) * ((double)Fr - (double)N * pr) / ((double)N * pr);
	const double p_value = exp( -chi_sq / 2.0 );
	trace_fmt( ", N=%zu, chi2=%.6f" , N , chi_sq );
	return p_value;
}

/**
 *	What: runs the matrix-rank test on every cipher's sample, one after another.
 *	WHY: maintain the battery loop — every test in this battery follows the same round.
 */
bool eval_rank_distri_of_matrix( const struct NistTestParams param , const eval_type type )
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
				const double p_value = test_rank( ctx->enc_text , ctx->total_bits );

				eval_result( i , p_value , ctx );
			}
		}
	}

	return nist_free( ctx );
}