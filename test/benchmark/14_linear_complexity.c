/**
 *  PROJECT Shangri-La Network
 *    @file 14_linear_complexity.c
 *   @brief TEST 14 — Linear Complexity (1000-bit blocks).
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
 *	
 *	What: cuts the sequence into 1000-bit blocks, finds the shortest linear feedback register that generates each block, and checks that the register lengths distribute as chance predicts.
 *	WHY: blocks the cipher produces that are too regular — or too irregular — for random bits show up here; this is the battery's tightest structure detector.
 *	Statistic: chi-squared over the seven deviation bins around the expected complexity, T_i = (-1)^M (L_i - mu) + 2/9 with mu = M/2 + (9 + (-1)^(M+1))/36 - (M/3 + 2/9)/2^M.
 *		the parity term is (-1)^(M+1) = -(-1)^M: for even M it is -1 — inverting it shifts mu by 2/36 = 0.0556, a fifth of a standard deviation of T. 
 *	P-value: incomplete gamma (igamc) with 6 degrees of freedom.
 *	CAVEAT: this test reads the packed ciphertext buffer (ctx->enc_text) and unpacks bits itself — unlike tests 1, 2, 4, 6, 11 and 13, which read the pre-unpacked ctx->epsilon buffer.
 *	NOTE: blocks are scored in parallel — one register set per worker, merged at the end.
 */

typedef struct
{
	size_t   cap;      /* coefficient capacity, == M + 1 */
	uint8_t *C , *B , *T;
} bm_ctx;

static inline void bm_free( bm_ctx *ctx )
{
	free( ctx->C ); free( ctx->B ); free( ctx->T );
	ctx->C = ctx->B = ctx->T = NULL;
	ctx->cap = 0;
}

/* Allocate once for a fixed block length M. Returns 0 on success. */
static inline int bm_init( bm_ctx *ctx , size_t M )
{
	ctx->cap = M + 1;
	ctx->C = malloc( ctx->cap );
	ctx->B = malloc( ctx->cap );
	ctx->T = malloc( ctx->cap );
	if( !ctx->C || !ctx->B || !ctx->T )
	{
		bm_free( ctx );
		return -1;
	}
	return 0;
}

/**
 *	Berlekamp-Massey over GF(2) — the linear complexity of one block.
 *	What: delivers the length of the shortest linear feedback register that generates the whole block.
 *	WHY: the deviation of this length from the expected value is what the test scores.
 *	NOTE: the input arrives one bit per byte, already de-packed from the bitstream.
 *	NOTE: the register set is reused across blocks — allocate once per worker, not per block.
 */
static size_t bm_linear_complexity( bm_ctx *ctx , const uint8_t *block_bits , size_t M )
{
	if( M == 0 )
		return 0;                       /* empty block: complexity 0 */
	if( ctx->cap < M + 1 )
		return (size_t)-1;              /* _buffer sized for a shorter M */

	uint8_t *C = ctx->C , *B = ctx->B , *T = ctx->T;

	memset( C , 0 , M + 1 );                /* C(D) = 1 */
	memset( B , 0 , M + 1 );                /* B(D) = 1 */
	C[0] = 1;
	B[0] = 1;

	size_t L = 0;
	size_t m = 1;

	for( size_t n = 0; n < M; n++ )
	{
		int d = block_bits[n] & 1;      /* discrepancy, GF(2) sum */
		for( size_t i = 1; i <= L; i++ ) /* L <= n here, no underflow */
			d ^= C[i] & block_bits[n - i];

		if( d == 0 )
		{
			m++;                        /* LFSR still valid */
			continue;
		}

		memcpy( T , C , M + 1 );            /* save C in case B must take it */
		for( size_t i = 0; i + m <= M; i++ )
			C[i + m] ^= B[i];           /* C += D^m * B */

		if( 2 * L <= n )
		{
			L = n + 1 - L;              /* minimal register must grow */
			memcpy( B , T , M + 1 );
			m = 1;
		}
		else
		{
			m++;
		}
	}

	return L;
}

/**
 *	What: scores one bit sequence by the complexity distribution of its 1000-bit blocks — or returns the skip marker when the sequence holds no complete block.
 *	WHY: the eval loop needs one number per sample to judge the cipher's output against.
 */
static double linear_complexity( const uint8_t *const enc_text , const size_t enc_len )
{
	const size_t total_bits = enc_len * 8;
	const size_t M = 1000;
	const size_t N = total_bits / M;
	if( N < 1 ) 
		return -1.0;
	const double MU = M / 2.0 + (9.0 + (M % 2 == 0 ? -1.0 : 1.0)) / 36.0 - ((M / 3.0 + 2.0 / 9.0) / pow( 2.0 , (double)M ));
	bm_ctx bm;
	
	if( bm_init( &bm , M ) == -1 )
		return -1.0;

	int v[7] = { 0 };
	uint8_t *block_bits = (uint8_t *)malloc( sizeof( uint8_t ) * M );

#pragma omp parallel
	{
		bm_ctx bm_local;
		uint8_t *bits_local = (uint8_t *)malloc( M );
		int vloc[7] = { 0 };
		int bm_ok = (bm_init( &bm_local , M ) == 0) && (bits_local != NULL);
		int block;
#pragma omp for schedule(static) nowait
		for( block = 0 ; block < (int)N ; block++ )
		{
			if( !bm_ok ) continue;
			const size_t bit_offset = block * M;
			for( size_t k = 0 ; k < M ; k++ )
			{
				const size_t byte_pos = (bit_offset + k) >> 3;
				const size_t bit_pos = (bit_offset + k) & 7;
				bits_local[k] = (enc_text[byte_pos] >> (7 - bit_pos)) & 1;
			}
			const size_t lc = bm_linear_complexity( &bm_local , bits_local , M );
			if( lc == (size_t)-1 ) continue;	/* error counted below */

			const double T_d = (double)lc - MU + 2.0 / 9.0;
			if( T_d <= -2.5 ) vloc[0]++;
			else if( T_d <= -1.5 ) vloc[1]++;
			else if( T_d <= -0.5 ) vloc[2]++;
			else if( T_d <= 0.5 ) vloc[3]++;
			else if( T_d <= 1.5 ) vloc[4]++;
			else if( T_d <= 2.5 ) vloc[5]++;
			else                   vloc[6]++;
		}

#pragma omp critical
		{
			for( int j = 0 ; j < 7 ; j++ ) v[j] += vloc[j];
		}
		bm_free( &bm_local );
		free( bits_local );
	}

	/* chi2 = sum (v_i - N*pi_i)^2 / (N*pi_i) */
	const double pi[7] = { 0.010417,0.03125,0.125,0.5,0.25,0.0625,0.020833 };
	double chi2 = 0.0;
	double dof = 6.0;	/* degrees of freedom (7 categories) */
	for( int j = 0; j < 7; j++ )
	{
		double exp_count = (double)N * pi[j];
		double diff = (double)v[j] - exp_count;
		chi2 += diff * diff / exp_count;
	}

	const double p_value = nist_igamc( dof / 2.0 , chi2 / 2.0 );
	trace_fmt( ", N=%zu, chi2=%.6f" , N , chi2 );
	bm_free( &bm );
	free( block_bits );

	return p_value;
}

/**
 *	What: runs the linear-complexity test on every cipher's sample, one after another.
 *	WHY: maintain the battery loop — every test in this battery follows the same round.
 */
bool eval_linear_complexity( const struct NistTestParams param , const eval_type type )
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
				const double p_value = linear_complexity( ctx->enc_text , ctx->enc_len );

				eval_result( i , p_value , ctx );
			}
		}
	}

	return nist_free( ctx );
}