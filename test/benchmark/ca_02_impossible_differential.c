/**
 *  PROJECT Shangri-La Network
 *    @file ca_02_impossible_differential.c
 *   @brief CRYPTANALYSIS SUITE 2 — IMPOSSIBLE DIFFERENTIAL (empirical screen).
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
 *	What: flips each of diff_bits input bits, runs diff_s trials per position, and counts per sampled byte
 *		how often the byte is EQUAL in the two ciphertexts.
 *	WHY: score whether the cipher's difference propagation is restricted — an equality that never happens,
 *		or one that always happens, both betray structure.
 *	Null: under a random permutation the ciphertext difference is uniform over nonzero strings,
 *		so a byte is equal with p0 = 1/256 (permutation-corrected: (2^(m-8)-1)/(2^m-1) — ~2^-8 relative, negligible).
 *	Signals — both impossible under the null:
 *		ALWAYS-equal (eq = N): a deterministic differential — the input difference can never reach that byte;
 *			p0^N <= CA_ALPHA/tests from N >= 4, so ANY occurrence flags.
 *		NEVER-equal (eq = 0): the output condition of an impossible differential;
 *			per-test resolution needs (255/256)^N <= CA_ALPHA/tests (N >= ~4000 at 8192 tests);
 *			below that the pooled count is still tested as one z against mu = tests * (255/256)^N.
 *	Scope: this suite SCREENS for restricted-propagation candidates — confirming a true impossible differential
 *		needs the analytical miss-in-the-middle derivation on the round function; the FAIL map is the candidate list.
 *	Statistics: exact closed-form tails for the two extreme counts; normal z for the pooled never-eq count
 *		(one test per iteration, 5 sigma conservative); the per-byte |z| is DIAGNOSTIC only — near lambda = N/256 ~ 1 the normal approximation is poor, treat it as a pointer, not a verdict.
 *	CAVEAT: trials within one iteration share the key — one fixed permutation — so the binomial variance understates the true spread; conservative direction.
 */

#define MAX_IMP_SAMPLES	1024

 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;
	uint32_t never_cnt[64];			/* never-eq observations per input bit — the candidate map */
	uint32_t n_never_eq;	/* sampled bytes never equal, pooled over all input differences */
	uint32_t always_cnt[64];
	uint32_t n_always_eq;	/* sampled bytes equal in EVERY trial */
	int never_at;			/* sampled byte of the first never-eq observation */
	int always_at;			/* sampled byte of the first always-eq observation */
	double z_never;			/* pooled z of the never-eq count (verdict statistic) */
	double max_z;			/* diagnostic: worst per-byte |z| of the equality count */
	int z_at;				/* sampled byte of the diagnostic worst z */
	int bit_at;				/* input bit carrying the diagnostic worst z */
	bool rc;				/* per-iteration verdict */
};

//	-------------------------------------------------------------------------------------	LOCAL INLINE
/**	One-line experiment description: parameters, both thresholds, active regime. */
static inline void trace_header( struct ca_context *const ctx , const struct ca_params param )
{
	char tmp[20] = { 0 };
	format_size( ctx->num_bytes , tmp , sizeof( tmp ) );
	const double n_tests = (double)param.diff_bits * (double)param.samples;
	const double mu_never = n_tests * pow( 255.0 / 256.0 , (double)param.diff_s );
	const bool never_single = pow( 255.0 / 256.0 , (double)param.diff_s ) <= CA_ALPHA / n_tests;

	trace_fmt( ": Data %s, %d input bits x %d trials, byte-equality over %d sampled bytes\n"
		, tmp , param.diff_bits , param.diff_s , param.samples );
	trace_fmt( "  - Null: an output byte is equal in the pair with p = 1/256 (random permutation).\n" );
	trace_fmt( "  ALWAYS-equal byte (eq = N): deterministic differential — ANY occurrence flags (p0^N is\n" );
	trace_fmt( "    below the Bonferroni budget from N = 4 up).\n" );
	trace_fmt( "  NEVER-equal: mu = %.1f over %d tests; pooled z gate 5.0. Per-test resolution\n" , mu_never , (int)n_tests );
	trace_fmt( "    %s: a single (input bit, byte) pair flags only when N >= ~4000 here.\n" , never_single ? "ACTIVE" : "inactive" );
	trace_fmt( "  This suite screens for candidates; confirming an impossible differential needs the\n" );
	trace_fmt( "  analytical miss-in-the-middle derivation on the round function.\n\n" );
}
//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
/**
 *	What: one iteration's measurement for one cipher — sweeps every input bit position, counts per sampled byte how often it stayed equal, and scores the always/never/pooled-z verdicts.
 *	WHY: the suite's verdict is the proportion of iterations free of an impossible-differential signal — this delivers one measurement per iteration.
 */
static struct result eval_impossible_differential( struct ca_context *const ctx , const struct ca_params param , const uint64_t pwd[8] , struct result results )
{
	uint32_t eq[MAX_IMP_SAMPLES] = { 0 };	/* equality counts per sampled byte, per input difference */

	/**
	 *  sweep the PAYLOAD only: total_bits includes the +256 enc_text slack the cipher does not encrypt (the differential suite still sweeps it ? noted in its review;
	 *  this suite does not inherit the issue)
	 */
	const size_t num_bits = ctx->num_bytes * 8;
	const double p0 = 1.0 / 256.0;
	const double n_tests = (double)param.diff_bits * (double)param.samples;

	const char *const max_iteration = init_progress( param.diff_bits * param.diff_s );
	size_t count = 0;
	double max_z = 0.0;
	int z_at = 0 , bit_at = 0;

	for( size_t b = 0 ; b < param.diff_bits ; b++ )
	{
		const size_t pos = (b * num_bits) / param.diff_bits;
		memset( eq , 0 , sizeof( eq ) );

		for( int s = 0 ; s < param.diff_s ; s++ )
		{
			ca_processing( ctx , update_progress( ++count , max_iteration ) );

			ca_gen_input( ctx );
			ca_duplicate_input( ctx );
			ctx->text2[pos / 8] ^= (uint8_t)(1u << (pos % 8));
			ca_encode( results.cipher , ctx , pwd );

			for( int j = 0 ; j < param.samples ; j++ )
			{
				const size_t o = ((size_t)j * ctx->num_bytes) / param.samples;
				if( ctx->enc_text[o] == ctx->enc_text2[o] )
					eq[j]++;
			}
		}

		/**
		 *  diagnostic per-byte z: pointer only, the normal approximation is poor at lambda = N/256 near 1 ? never a verdict by itself
		 */
		const double lambda = (double)param.diff_s * p0;
		const double sd = sqrt( lambda * (1.0 - p0) );

		for( int j = 0 ; j < param.samples ; j++ )
		{
			if( eq[j] == 0 )
			{
				results.n_never_eq++;
				results.never_cnt[b]++;
				if( results.n_never_eq == 1 )
					results.never_at = j;
			}
			if( eq[j] == (uint32_t)param.diff_s )
			{
				results.n_always_eq++;
				results.always_cnt[b]++;
				if( results.n_always_eq == 1 )
					results.always_at = j;
			}
			const double z = fabs( (double)eq[j] - lambda ) / sd;
			if( z > max_z )
			{
				max_z = z;
				z_at = j;
				bit_at = (int)b;
			}
		}
	}

	/*	verdict statistics: exact tails for the extremes, pooled z for never-eq	*/
	const bool always_significant = (param.diff_s >= 4) && (pow( p0 , (double)param.diff_s ) <= CA_ALPHA / n_tests);
	const bool never_single = pow( 1.0 - p0 , (double)param.diff_s ) <= CA_ALPHA / n_tests;

	const double mu_never = n_tests * pow( 1.0 - p0 , (double)param.diff_s );
	results.z_never = (mu_never > 0.0) ? ((double)results.n_never_eq - mu_never) / sqrt( mu_never ) : 0.0;
	results.max_z = max_z;
	results.z_at = z_at;
	results.bit_at = bit_at;

	results.rc = !((always_significant && results.n_always_eq > 0) 
				|| (never_single && results.n_never_eq > 0) 
				|| (results.z_never > 5.0));

	return results;
}
//	-------------------------------------------------------------------------------------	API
/**
 *	What: runs the impossible-differential suite for all three ciphers — fresh key material per iteration, one result per cipher, report on exit.
 *	WHY: maintain the battery loop — every suite in this battery follows the same round.
 */
bool ca_eval_impossible_differential( struct ca_context *const ctx , const struct ca_params param )
{
	struct result results[] =
	{
		  { 0 , { 0 } , 0 , { 0 } , 0 , 0 , 0 , 0.0 , 0.0 , 0 , 0 , false }
		, { 1 , { 0 } , 0 , { 0 } , 0 , 0 , 0 , 0.0 , 0.0 , 0 , 0 , false }
		, { 2 , { 0 } , 0 , { 0 } , 0 , 0 , 0 , 0.0 , 0.0 , 0 , 0 , false }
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
			/*	fresh result per iteration — no stale maxima (house rule)	*/
			struct result r = { i , { 0 } , 0 , { 0 } , 0 , 0 , 0 , 0.0 , 0.0 , 0 , 0 , false };
			const struct result res = eval_impossible_differential( ctx , param , pwd , r );

			trace_fmt( " %s: never=%u always=%u, zNever=%.2f, maxDiagZ=%.2f (b%d, byte %d)"
				, cipher_names[i] , res.n_never_eq , res.n_always_eq , res.z_never
				, res.max_z , res.bit_at , res.z_at  );

			count += 1;
			ca_end_eval( i , ctx , res.rc );
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too
			/*	on FAIL, the candidate map: input bits carrying restricted propagation	*/
			if( !res.rc )
			{
				trace_fmt( "    difference map:" );
				for( size_t b = 0 ; b < param.diff_bits && b < 64 ; b++ )
				{
					if( res.never_cnt[b] > 0 )
						trace_fmt( " b%zd: %u never-eq" , b , res.never_cnt[b] );
					if( res.always_cnt[b] > 0 )
						trace_fmt( " b%zd: %u ALWAYS-eq" , b , res.always_cnt[b] );
				}
				trace_fmt( "\n" );
			}

			/**
			 *  aggregate the worst case across iterations; on FAIL keep the last failing values (no accumulated sums)
			 */
			results[i].n_never_eq = max( results[i].n_never_eq , res.n_never_eq );
			results[i].n_always_eq = max( results[i].n_always_eq , res.n_always_eq );
			if( fabs( res.z_never ) > fabs( results[i].z_never ) )
				results[i].z_never = res.z_never;
			if( res.max_z > results[i].max_z )
			{
				results[i].max_z = res.max_z;
				results[i].z_at = res.z_at;
				results[i].bit_at = res.bit_at;
			}
			if( res.n_always_eq > 0 )
				results[i].always_at = res.always_at;
			if( res.n_never_eq > 0 )
				results[i].never_at = res.never_at;
		}
	}

	//	Log report
	FILE *fd = fopen( CRYPTANALYSIS_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		char tmp2[20] = { 0 };
		fprintf( fd , "------\n %-30.30s %14.14s | %15s | %15s | %15s | %15s | %-13s\n"
			, "Impossible diff" , ca_qty_size( ctx , tmp2 ) , "never eq" , "always eq" , "z never" , "max diag z" , "Status" );
		fprintf( fd , " ----------------------------------------------|-----------------|-----------------|-----------------|-----------------|---------------\n" );

		for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
			fprintf( fd , " %45.45s | %15u | %15u | %15.2f | %15.2f | %-13.13s\n"
				, cipher_names[i] , results[i].n_never_eq , results[i].n_always_eq
				, results[i].z_never , results[i].max_z
				, ca_passed( i , ctx ) ? "PASS" : "**FAIL" );
		fclose( fd );
	}
	return ans;
}
