/**
 *  PROJECT Shangri-La Network
 *    @file 9_approximate_entropy.c
 *   @brief TEST 9 — Approximate Entropy (m = 10).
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

#define M_APeN  10

/**
 *	What: compares the frequency of every 10-bit pattern with the frequency of every 11-bit pattern — in pattern-free bits the two frequency profiles differ by a predictable amount.
 *	WHY: score whether the cipher favors some short patterns — a pattern preference widens the gap between the two profiles.
 *	Statistic: the difference of the two pattern-frequency entropies, ApEn = phi(m) - phi(m+1), taken circularly.
 *	P-value: incomplete gamma (igamc) with 2^(m-1) degrees of freedom.
 *	CAVEAT: this test reads the packed ciphertext buffer (ctx->enc_text) and unpacks bits itself — unlike tests 1, 2, 4 and 6, which read the pre-unpacked ctx->epsilon buffer.
 *	CAVEAT: the unpacking must match the shared get_bit order (MSB-first inside each byte) — a reversed byte order permutes the sequence and silently changes the test.
 *	CAVEAT: valid only while the sequence holds at least 2^(m+5) bits — 32,768 bits at m = 10 — so the smallest rungs return the skip marker.
 */

 /**
  *	What: scores one bit sequence by the gap between its m-bit and (m+1)-bit pattern profiles, returning the p-value — or the skip marker when the sequence is too short for the pattern length.
  *	WHY: the eval loop needs one number per sample to judge the cipher's output against.
  */
static double approximate_entropy_test( const uint8_t *const bits , const size_t nbits , const int m )
{
	if( nbits < ((size_t)1 << (m + 5)) )
		return -1.0;

	/* Convert bits to flat 0/1 array */
	uint8_t *const bit = (uint8_t *)malloc( nbits + m + 1 );
	if( !bit ) 
		return -1;

	for( size_t i = 0; i < nbits; i++ )
		bit[i] = get_bit(bits , i );

	/* Circular extension */
	for( int i = 0; i < m; i++ )
		bit[nbits + i] = bit[i];

	const double n = (double)nbits;

	/* Compute phi(m) */
	const int num_patterns_m = 1 << m;
	uint32_t *const count_m = (uint32_t *)calloc( num_patterns_m , sizeof( uint32_t ) );
	if( !count_m )
	{
		free( bit ); 
		return -1;
	}

	for( size_t i = 0; i < nbits; i++ )
	{
		uint32_t idx = 0;
		for( int j = 0; j < m; j++ )
			idx = (idx << 1) | bit[i + j];
		count_m[idx]++;
	}

	double phi_m = 0.0;
	for( int i = 0; i < num_patterns_m; i++ )
	{
		if( count_m[i] > 0 )
		{
			const double p = (double)count_m[i] / n;
			phi_m += p * log( p );
		}
	}

	free( count_m );

	/* Compute phi(m+1) */
	const int m1 = m + 1;
	const int num_patterns_m1 = 1 << m1;
	uint32_t *const count_m1 = (uint32_t *)calloc( num_patterns_m1 , sizeof( uint32_t ) );
	if( !count_m1 )
	{
		free( bit ); 
		return -1;
	}

	for( size_t i = 0; i < nbits; i++ )
	{
		uint32_t idx = 0;
		for( int j = 0; j < m1; j++ )
			idx = (idx << 1) | bit[i + j];
		count_m1[idx]++;
	}

	double phi_m1 = 0.0;
	for( int i = 0; i < num_patterns_m1; i++ )
	{
		if( count_m1[i] > 0 )
		{
			const double p = (double)count_m1[i] / n;
			phi_m1 += p * log( p );
		}
	}

	free( count_m1 );
	free( bit );

	/* ApEn and chi-square */
	const double apen = phi_m - phi_m1;
	const double chi2 = 2.0 * n * (log( 2.0 ) - apen);
	const double a = (double)(1 << (m - 1));
	double p_value = nist_igamc( a , chi2 / 2.0 );

	trace_fmt( ",m=%d, ApEn=%.6f, chi2=%.4f" , m , apen , chi2  );

	return p_value;
}


/**
 *	What: runs the approximate-entropy test on every cipher's sample, one after another.
 *	WHY: maintain the battery loop — every test in this battery follows the same round.
 */
bool eval_approximate_entropy( const struct NistTestParams param , const eval_type type )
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
				const double p_value = approximate_entropy_test( ctx->enc_text , ctx->total_bits , M_APeN );

				eval_result( i , p_value , ctx );
			}
		}
	}

	return nist_free( ctx );
}