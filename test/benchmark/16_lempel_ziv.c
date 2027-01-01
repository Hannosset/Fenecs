/**
 *  PROJECT Shangri-La Network
 *    @file 16_lempel_ziv.c
 *   @brief TEST 16 — Lempel-Ziv Compression.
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
 *	What: parses the reversed sequence into distinct words and scores how many words pattern-free bits produce.
 *	WHY: score whether the cipher's output is compressible — repeated patterns cut the word count short.
 *	Statistic: W_obs = 1 (the null word) + words parsed — the candidate grows one bit while already in the dictionary, and the first extension NOT in it is added and counted.
 *	P-value: one-sided Phi((W_obs - mu) / sigma) — only over-compression (W_obs below the mean) can fail.
 *	CAVEAT: the spec defines the constants only for exactly 1,000,000 bits — shorter sequences return the skip marker, longer ones are scored on their first 1e6 bits; fresh keys per sequence make the prefixes independent.
 *	CAVEAT: the spec's printed p-value formula is garbled — its own worked example (W_obs = 69600 gives P = 0.949310) matches only the one-sided form above.
 */
#define LZ_N_BITS     1000000
#define LZ_MU         69586.25
#define LZ_SIGMA2     70.448718
#define LZ_WORD_CAP   4096
#define LZ_SET_BITS   18
#define LZ_SET_SIZE   (1u << LZ_SET_BITS)

static uint64_t lz_dict[LZ_SET_SIZE];

/*	extends the word's hash by one bit — the candidate word grows at its tail */
static inline uint64_t lz_hash_step( uint64_t h , const uint8_t bit )
{
	return (h ^ (uint64_t)(0x100u + bit)) * 0x100000001B3ull;
}

/*	place one word hash into the open-addressing set; collisions walk linearly */
static void lz_add( uint64_t h )
{
	uint32_t idx = (uint32_t)(h >> (64 - LZ_SET_BITS));
	while( lz_dict[idx] != 0 )
		idx = (idx + 1) & (LZ_SET_SIZE - 1);
	lz_dict[idx] = h;
}

/*	test one word hash against the set — an empty slot reads 0 */
static bool lz_in_dict( uint64_t h )
{
	uint32_t idx = (uint32_t)(h >> (64 - LZ_SET_BITS));
	for( ;; )
	{
		if( lz_dict[idx] == h )	return true;
		if( lz_dict[idx] == 0 )	return false;
		idx = (idx + 1) & (LZ_SET_SIZE - 1);
	}
}

/**
 *	What: scores one bit sequence by its word count — the p-value, or the skip marker below 1,000,000 bits.
 *	WHY: the eval loop needs one number per sample to judge the cipher's output against.
 *	NOTE: the dictionary is a set of 64-bit word hashes — the hash extends one step per bit, and the collision probability is far below the test's resolution (mu +- 8.4), so a collision cannot move a verdict.
 *	NOTE: the word-length cap bounds the work on degenerate (periodic) input — any sequence reaching the cap is already far below the mean, so the cap cannot change a verdict.
 */
static double lempel_ziv_test( const uint8_t *const epsilon , const size_t n_bits )
{
	if( n_bits < LZ_N_BITS )
		return -1.0;                        /* spec constants valid only at exactly 1e6 */

	memset( lz_dict , 0 , sizeof( lz_dict ) );

	size_t W_obs = 1;                       /* the null word */
	size_t i = 0;                           /* position in the reversed sequence */

	while( i < LZ_N_BITS )
	{
		const size_t k_cap = (LZ_WORD_CAP < (LZ_N_BITS - i)) ? LZ_WORD_CAP : (LZ_N_BITS - i);

		/*  r[j] = epsilon[n_bits - 1 - j]; the word starts at r[i] and grows by appending r[i+k] (the next bit toward the sequence start). */
		size_t k = 1;
		uint64_t h = lz_hash_step( 1 , epsilon[n_bits - i - 1] );
		while( k < k_cap && lz_in_dict( h ) )
		{
			h = lz_hash_step( h , epsilon[n_bits - i - k - 1] );
			k++;
		}

		lz_add( h );                        /* capped words re-add: degenerate input only */
		W_obs++;
		i += k;
	}

	const double sigma = sqrt( LZ_SIGMA2 );
	trace_fmt( ", W_obs=%zu" , W_obs );
	return 0.5 * nist_erfc( (LZ_MU - (double)W_obs) / (sigma * 1.41421356237309504880) );
}

bool eval_lempel_ziv( const struct NistTestParams param , const eval_type type )
{
	const struct nist_context *const ctx = nist_init( param , type );

	uint16_t count = 0;
	while( ctx->keepon && ++count < ctx->num_tests * 40 )
	{
		gen_input( ctx );

		for( int i = 0 ; cipher_names[i] != NULL ; i++ )
		{
			if( rand_encode( i , ctx ) )
			{
				const double p_value = lempel_ziv_test( ctx->epsilon , ctx->total_bits );
				eval_result( i , p_value , ctx );
			}
		}
	}
	return nist_free( ctx );
}
