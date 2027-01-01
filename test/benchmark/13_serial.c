/**
 *  PROJECT Shangri-La Network
 *    @file 13_serial.c
 *   @brief TEST 13 — Serial (m-bit patterns, circular).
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
 *	What: counts the occurrences of every m-, (m-1)- and (m-2)-bit pattern — taken circularly, the end wraps into the start — and compares the three frequency profiles.
 *	WHY: score whether the cipher favors some short patterns; in pattern-free bits the three profiles differ by predictable amounts.
 *	Statistic: the two profile differences D1 and D2 — the spec's nabla psi2 and nabla squared psi2.
 *	P-value: two igamc tests, 2^(m-2) and 2^(m-3) degrees of freedom; the verdict combines the pair by Sidak.
 *	CAVEAT: the pattern length follows the sample size — m = floor(log2 n) - 4, capped to 5..16 — so short samples get shorter patterns and the test never degenerates.
 *	CAVEAT: this test consumes ctx->epsilon — one bit per byte, pre-unpacked by the framework.
 */

 /**
  *	What: scores one bit sequence — counts the three pattern families circularly and fills the two p-values, or the skip markers when the tables cannot be allocated.
  *	WHY: the eval loop needs one pair of numbers per sample to judge the cipher's output against.
  *	NOTE: the sliding window counts all three pattern lengths in one pass — one scan instead of three.
  *	NOTE: the profile differences are clamped at zero — floating-point noise on sparse inputs can nudge a difference negative, and the gamma tail is undefined there.
  */
static void test_serial( const uint8_t *const bits , const size_t bits_len , const int m , double *const p1 , double *const p2 )
{
	const size_t table_size_m = (size_t)1 << m;
	const size_t table_size_m1 = (size_t)1 << (m - 1);
	const size_t table_size_m2 = (size_t)1 << (m - 2);

	/**
	 *  Frequency tables: uint32_t suffices (counts < 2^32 for any sequence the suite runs) and cuts the footprint 4x vs double.
	 *  Sum-of-squares accumulates in double; at /max it peaks ~4.6e18 -- no overflow.
	 */
	uint32_t *const nu_m = (uint32_t *)calloc( table_size_m , sizeof( uint32_t ) );
	uint32_t *const nu_m1 = (uint32_t *)calloc( table_size_m1 , sizeof( uint32_t ) );
	uint32_t *const nu_m2 = (uint32_t *)calloc( table_size_m2 , sizeof( uint32_t ) );

	if( nu_m != NULL && nu_m1 != NULL && nu_m2 != NULL )
	{
		/**
		 *  Count patterns using sliding window O(n) instead of O(n*m)
		 */
		const size_t mask_m = ((size_t)1 << m) - 1;
		const size_t mask_m1 = ((size_t)1 << (m - 1)) - 1;
		const size_t mask_m2 = ((size_t)1 << (m - 2)) - 1;
		size_t pat = 0;

		/**
		 *  Initialize: fill first m bits (circular wrap)
		 */
		for( size_t i = 0; i < (size_t)m; i++ )
		{
			const size_t idx = (i < bits_len) ? i : (i - bits_len);
			pat = ((pat << 1) | bits[idx]) & mask_m;
		}

		/**
		 *  Slide through all n positions (circular)
		 */
		for( size_t i = 0; i < bits_len; i++ )
		{
			nu_m[pat]++;
			nu_m1[(pat >> 1) & mask_m1]++;
			nu_m2[(pat >> 2) & mask_m2]++;

			/**
			 *  Slide window: add next bit
			 */
			size_t next_idx = i + m;
			if( next_idx >= bits_len )
				next_idx -= bits_len;
			pat = ((pat << 1) | bits[next_idx]) & mask_m;
		}

		/**
		 *  Compute psi2 values
		 */
		double psi2_m = 0 , psi2_m1 = 0 , psi2_m2 = 0;
		{
			size_t i;
			for( i = 0; i < table_size_m; i++ )
				psi2_m += (double)nu_m[i] * (double)nu_m[i];
			psi2_m = (double)table_size_m / bits_len * psi2_m - bits_len;

			for( i = 0; i < table_size_m1; i++ )
				psi2_m1 += (double)nu_m1[i] * (double)nu_m1[i];
			psi2_m1 = (double)table_size_m1 / bits_len * psi2_m1 - bits_len;

			for( i = 0; i < table_size_m2; i++ )
				psi2_m2 += (double)nu_m2[i] * (double)nu_m2[i];
			psi2_m2 = (double)table_size_m2 / bits_len * psi2_m2 - bits_len;
		}

		/**
		 *  Differences clamped at 0: floating-point noise on sparse inputs can make a difference slightly negative, and igamc(a, x < 0) is undefined.
		 *  Clamping yields p = 1 -- the correct verdict for an exactly-uniform sequence.
		 *  Both differences are clamped: either has the same right to refuse, and the guard is free.
		 */
		const double dpsi2_m = MAX( psi2_m - psi2_m1 , 0.0 );
		const double d2psi2_m = MAX( psi2_m - 2.0 * psi2_m1 + psi2_m2 , 0.0 );

		*p1 = nist_igamc( (double)(1U << (m - 2)) , dpsi2_m / 2.0 );
		*p2 = nist_igamc( (double)(1U << (m - 3)) , d2psi2_m / 2.0 );
	
		trace_fmt( ", m=%d, D1=%.4f, D2=%.4f" ,m , dpsi2_m , d2psi2_m  );
	}
	else
	{
		/**
		 *  allocation failure: negative p = skip, the framework regenerates
		 */
		*p1 = -1.0;
		*p2 = -1.0;
	}

	free( nu_m2 );
	free( nu_m1 );
	free( nu_m );
}

/**
 *	What: runs the serial test on every cipher's sample, one after another, with the pattern length chosen per sample size.
 *	WHY: maintain the battery loop — every test in this battery follows the same round.
 */
bool eval_serial( const struct NistTestParams param , const eval_type type )
{
	const struct nist_context *const ctx = nist_init( param , type );

	/*
	 *  Dynamic m, see header note. Operating points:
	 *      self-test 400 Kbit -> 14, 12 KB -> 12, 256 KB -> 16 (capped).
	 */
	int m = (int)floor( log2( (double)ctx->total_bits ) ) - 4;
	if( m > 16 ) m = 16;
	if( m < 5 )  m = 5;

	uint16_t count = 0;
	while( ctx->keepon && count < ctx->num_tests * 40 )
	{
		gen_input( ctx );

		for( int i = 0 ; cipher_names[i] != NULL ; i++ )
		{
			if( rand_encode( i , ctx ) )
			{
				/**
				 *  ctx->epsilon already holds one 0/1 byte per bit, MSB-first -- the same layout test_frequency consumes, so no unpack copy.
				 */
				double p1_val , p2_val;
				test_serial( ctx->epsilon , ctx->total_bits , m , &p1_val , &p2_val );

				double p_vals[2] = { p1_val , p2_val };
				eval_arr_result( i , p_vals , 2 , ctx );	/* marginals -> histogram, Sidak -> verdict */
			}
		}
	}

	return nist_free( ctx );
}
