/**
 *  PROJECT Shangri-La Network
 *    @file ca_07_related_key.c
 *   @brief CRYPTANALYSIS SUITE 7 — RELATED KEY.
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
 *	What: for each of key_bits evenly spread key-bit positions, runs key_s trials — one plaintext fixed, encrypted under the base key and again under a key differing in exactly that one bit.
 *	WHY: score whether every key bit reaches each ciphertext bit with p = 0.5 — the empirical check of the cipher's per-block keying claim.
 *	Null: each ciphertext bit flips independently with p = 0.5, per key bit and pooled.
 *	Signals: a per-key-bit z above the gate is a schedule leak — its flip reaches the ciphertext too little (stuck bit, raw material for slide/MITM structure) or too strongly (a biased path).
 *	CAVEAT: 32 tests per iteration give an expected null maximum near 2.2 sigma, so the fixed 5.0 gate is wide safe without Bonferroni.
 */

 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;
	double avg_avl;		/* aggregate avalanche over all swept key bits (ideal 0.5) */
	double max_z;		/* worst per-key-bit z */
	double agg_z;		/* aggregate z over all key bits pooled */
	int bit_at;			/* key bit carrying the worst z */
	bool rc;			/* per-iteration verdict */
	double z_bit[64];	/* per-key-bit z — the schedule map, printed on FAIL */
};

//	-------------------------------------------------------------------------------------	LOCAL INLINE
static inline void trace_header( struct ca_context *const ctx , const struct ca_params param )
{
	char tmp[20] = { 0 };
	format_size( ctx->num_bytes , tmp , sizeof( tmp ) );
	trace_fmt( ": Data %s, %d key bits of 512 x %d trials, per-key-bit avalanche over %d sampled bytes\n"
		, tmp , param.key_bits , param.key_s , param.samples );
	trace_fmt( "  - Gate: per-bit z and aggregate z < 5.0 (32 tests per iteration: null max ~2.2 sigma, so 5.0 is wide safe)\n" );
	trace_fmt( "  Null: one KEY-bit flip (plaintext held fixed) changes each ciphertext bit with p = 0.5.\n" );
	trace_fmt( "  A key bit above the gate is a schedule leak: its flip reaches the ciphertext too little (stuck)\n" );
	trace_fmt( "  or too strongly. The per-bit z list on FAIL is the schedule map.\n\n" );
}

//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
static struct result eval_related_key( struct ca_context *const ctx , const struct ca_params param , const uint64_t pwd[8] , struct result results )
{
	double sum_bit[64] = { 0 };		/* differing-bit counts per swept key bit */
	double sum_total = 0.0;

	const size_t kbits = 8 * sizeof( uint64_t ) * 8;			/* 512 key bits */
	const size_t bits_per_trial = param.samples * 8;
	const char *const max_iteration = init_progress( param.key_bits * param.key_s );
	size_t count = 0;

	for( size_t b = 0 ; b < param.key_bits ; b++ )
	{
		/*	swept key bit, evenly spread over the full 512-bit key	*/
		const size_t kb = (b * kbits) / param.key_bits;

		for( int s = 0 ; s < param.key_s ; s++ )
		{
			ca_processing( ctx , update_progress( ++count , max_iteration ) );

			/*	fresh random plaintext, encrypted under the base key (baseline)	*/
			ca_gen_input( ctx );
			ca_encode( results.cipher , ctx , pwd );

			/*	second encryption: SAME plaintext, key differing in one bit.
				The mask MUST be 64-bit — an 8-bit shift truncates to zero for
				kb % 64 >= 8, and 1u << 32+ is UB (the bug that made the dead
				key bits and the z = 1024 column).	*/
			uint64_t pwd2[8];
			memcpy( pwd2 , pwd , sizeof( uint64_t ) * 8 );
			pwd2[kb / 64] ^= (uint64_t)1 << (kb % 64);
			ca_duplicate_input( ctx );
			ca_encode2( results.cipher , ctx , pwd2 );

			/*	score the difference over the sampled offsets only	*/
			int d = 0;
			for( int j = 0 ; j < param.samples ; j++ )
			{
				const size_t o = ((size_t)j * ctx->num_bytes) / param.samples;
				const uint8_t x = (uint8_t)(ctx->enc_text[o] ^ ctx->enc_text2[o]);
				if( x != 0 )
					d += (int)ca_popcount( &x , 1 );
			}
			sum_bit[b] += (double)d;
			sum_total += (double)d;
		}
	}

	/*	per-key-bit z: null p = 0.5 per ciphertext bit over n_bit Bernoulli trials	*/
	const double n_bit = (double)param.key_s * (double)bits_per_trial;
	const double se_bit = sqrt( 0.25 / n_bit );

	for( size_t b = 0 ; b < param.key_bits ; b++ )
	{
		const double avg = sum_bit[b] / n_bit;
		const double z = fabs( avg - 0.5 ) / se_bit;
		results.z_bit[b] = z;
		if( z > results.max_z )
		{
			results.max_z = z;
			results.bit_at = (int)b;
		}
	}

	/*	aggregate over all swept bits pooled — dilutes a single weak bit by
		sqrt(key_bits), so the per-bit column is the headline, this is secondary	*/
	const double n_all = (double)param.key_bits * n_bit;
	results.avg_avl = sum_total / n_all;
	results.agg_z = fabs( results.avg_avl - 0.5 ) / sqrt( 0.25 / n_all );
	results.rc = (results.max_z < 5.0 && results.agg_z < 5.0);

	/*	on FAIL, print the schedule map: every key bit above 3 sigma. Values
		of 2-3.5 sigma are the null ceiling for 32 tests; a bit RECURRING at
		the same index across iterations is the pattern to chase.	*/
	if( !results.rc )
	{
		trace_fmt( "  schedule map:" );
		for( size_t b = 0 ; b < param.key_bits ; b++ )
			if( results.z_bit[b] > 3.0 )
				trace_fmt( " b%zd=%.1f" , b , results.z_bit[b] );
		trace_fmt( "\n" );
	}
	return results;
}

//	-------------------------------------------------------------------------------------	API
bool ca_eval_related_key( struct ca_context *const ctx , const struct ca_params param )
{
	struct result results[] =
	{
		  { 0 , 0.0 , 0.0 , 0.0 , 0 , false , { 0.0 } }
		, { 1 , 0.0 , 0.0 , 0.0 , 0 , false , { 0.0 } }
		, { 2 , 0.0 , 0.0 , 0.0 , 0 , false , { 0.0 } }
	};
	bool ans = true;

	trace_header( ctx , param );

	uint16_t count = 0;
	while( ctx->keepon && count < ctx->num_tests * 40 )
	{
		uint64_t pwd[8];
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );	// new key material per iteration

		for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			/*	fresh result per iteration — no stale maxima (same rule as the
				differential suite; see the TODO there)	*/
			struct result r = { i , 0.0 , 0.0 , 0.0 , 0 , false , { 0.0 } };
			const struct result res = eval_related_key( ctx , param , pwd , r );

			if( res.rc )
				trace_fmt( " %s: AvgAvl=%.5f, MaxBitZ=%.2f (bit %d), AggZ=%.2f"
					, cipher_names[i] , res.avg_avl , res.max_z , res.bit_at , res.agg_z );
			else
				trace_fmt( " %s: AvgAvl=%.5f, MaxBitZ=%.2f (bit %d), AggZ=%.2f"
					, cipher_names[i] , res.avg_avl , res.max_z , res.bit_at , res.agg_z );
			/* the schedule map is printed inside eval_related on FAIL */

			count += 1;

			/*	verdict machinery: counts the iteration, applies _second_chance	*/
			ca_end_eval( i , ctx , res.rc );
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too

			if( res.rc )
			{
				/*	avg_avl: keep the iteration farthest from 0.5 (worst case)	*/
				if( results[i].avg_avl == 0.0 )
					results[i].avg_avl = res.avg_avl;
				else if( fabs( res.avg_avl - 0.5 ) > fabs( results[i].avg_avl - 0.5 ) )
					results[i].avg_avl = res.avg_avl;
				results[i].max_z = max( results[i].max_z , res.max_z );
				results[i].agg_z = max( results[i].agg_z , res.agg_z );
				results[i].bit_at = res.bit_at;
			}
			else
			{
				/*	keep the LAST failing values, not an accumulated sum	*/
				results[i].max_z = res.max_z;
				results[i].agg_z = res.agg_z;
				results[i].bit_at = res.bit_at;
			}
		}
	}

	//	Log report
	FILE *fd = fopen( CRYPTANALYSIS_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		char tmp2[20] = { 0 };
		fprintf( fd , "------\n %-30.30s %14.14s | %15s | %15s | %12s | %15s | %-13s\n"
			, ctx->label , ca_qty_size( ctx , tmp2 ) , "avg avl" , "max bit z" , "at bit" , "agg z" , "Status" );
		fprintf( fd , " ----------------------------------------------|-----------------|-----------------|--------------|-----------------|---------------\n" );

		for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
			fprintf( fd , " %45.45s | %15.5f | %15.2f | %12d | %15.2f | %-13.13s\n"
				, cipher_names[i] , results[i].avg_avl , results[i].max_z , results[i].bit_at , results[i].agg_z
				, ca_passed( i , ctx ) ? "PASS" : "**FAIL" );
		fclose( fd );
	}
	return ans;
}
