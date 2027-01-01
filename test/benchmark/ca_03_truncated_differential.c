/**
 *  PROJECT Shangri-La Network
 *    @file ca_03_truncated_differential.c
 *   @brief CRYPTANALYSIS SUITE 3 — TRUNCATED DIFFERENTIAL.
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
 *	What: flips each of diff_bits input bits, runs diff_s trials per position, and counts per sampled byte how often the byte difference is ZERO — the byte stayed inactive.
 *	WHY: score whether the cipher confines a difference to a subset of bytes — the signature of a truncated differential.
 *	NOTE: distinct from suite 2: that suite scores the EXTREMES of per-byte equality (never/always equal);
 *		this suite scores the whole inactive distribution and the per-trial inactive count.
 *	Null: each output byte is inactive with p0 = 1/256 (difference uniform over nonzero;
 *		permutation correction negligible — the per-byte gate has margin for it).
 *	Statistics — all ONE-SIDED (excess inactive only; the deficit side is suite 2's never-equal signal, so dropping it here doubles the per-byte power):
 *		Pooled z over all trials x sampled bytes — one test per iteration, gate 5.0.
 *		Per-byte z — the headline; the null maximum over the sampled bytes is ~3.2 sigma, so 5.0 is wide safe.
 *		Wide truncation — trials with >= k simultaneously inactive bytes; k budget-calibrated as the smallest k with P(Poisson(lam) >= k) x trials <= CA_ALPHA; ANY occurrence flags the iteration.
 *	CAVEAT: trials within one iteration share the key — counts are correlated; conservative direction for the gates.
 */

#define MAX_TRUNC_SAMPLES	1024

 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;
	double z_pool;			/* pooled excess-inactive z (verdict statistic) */
	double max_byte_z;		/* worst per-byte excess-inactive z */
	double mu_byte;
	double sd_byte ;
	int byte_at;			/* sampled byte carrying the worst per-byte z */
	uint32_t n_wide;		/* wide-truncation events (any occurrence flags) */
	int wide_at;			/* input bit of the first wide-truncation event */
	uint32_t inactive[MAX_TRUNC_SAMPLES];	/* per sampled byte: trials with byte difference zero */
	uint32_t wide_cnt[64];					/* wide-truncation events per input bit */
	bool rc;				/* per-iteration verdict */
};

//	-------------------------------------------------------------------------------------	LOCAL INLINE
/**	One-line experiment description: parameters, all three gates. */
static inline void trace_header( struct ca_context *const ctx , const struct ca_params param )
{
	char tmp[20] = { 0 };
	format_size( ctx->num_bytes , tmp , sizeof( tmp ) );

	const double n_tot = (double)param.diff_bits * (double)param.diff_s;
	const double p0 = 1.0 / 256.0;
	const double lam_byte = n_tot * p0;					/* per-byte null mean */
	const double lam_trial = (double)param.samples * p0;	/* per-trial inactive count, Poisson */
	const int k_wide = wide_threshold( lam_trial , n_tot );

	trace_fmt( ": Data %s, %d input bits x %d trials, inactive-byte profile over %d sampled bytes\n"
		, tmp , param.diff_bits , param.diff_s , param.samples );
	trace_fmt( "  - Null: each output byte inactive with p = 1/256 (difference uniform over nonzero).\n" );
	trace_fmt( "  Per-byte: null mean %.1f inactive per byte over %d trials; excess gate 5.0\n" , lam_byte , (int)n_tot );
	trace_fmt( "    (null max over %d bytes ~3.2 sigma). One-sided: excess inactive only —\n" , param.samples );
	trace_fmt( "    the deficit side is the impossible-diff suite's never-equal signal.\n" );
	trace_fmt( "  Pooled: gate 5.0 over %d tests.\n" , (int)n_tot );
	trace_fmt( "  Wide truncation: a trial with >= %d simultaneously inactive bytes flags\n" , k_wide );
	trace_fmt( "    (Poisson(%.2f) tail x %d trials <= CA_ALPHA). Any occurrence is a bitvector.\n\n" , lam_trial , (int)n_tot );
}

//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
/**
 *	What: one iteration's measurement for one cipher — sweeps every input bit position, profiles the per-byte inactivity,
 *		and scores the pooled z, the per-byte excess z and the wide-truncation events.
 *	WHY: the suite's verdict is the proportion of iterations free of a truncated-differential signature — this delivers one measurement per iteration.
 */
static struct result eval_truncated_differential( struct ca_context *const ctx , const struct ca_params param , const uint64_t pwd[8] , struct result results )
{
	/*	sweep the PAYLOAD only: total_bits includes the +256 enc_text slack
		the cipher does not encrypt (as fixed in the impossible suite)	*/
	const size_t num_bits = ctx->num_bytes * 8;
	const double p0 = 1.0 / 256.0;
	const double n_tot = (double)param.diff_bits * (double)param.diff_s;

	const int k_wide = wide_threshold( (double)param.samples * p0 , n_tot );
	const char *const max_iteration = init_progress( param.diff_bits * param.diff_s );
	size_t count = 0;
	uint32_t n_wide = 0;
	int wide_at = 0;
	uint64_t n_inactive_total = 0;

	for( size_t b = 0 ; b < param.diff_bits ; b++ )
	{
		const size_t pos = (b * num_bits) / param.diff_bits;

		for( int s = 0 ; s < param.diff_s ; s++ )
		{
			ca_processing( ctx , update_progress( ++count , max_iteration ) );

			ca_gen_input( ctx );
			ca_duplicate_input( ctx );
			ctx->text2[pos / 8] ^= (uint8_t)(1u << (pos % 8));
			ca_encode( results.cipher , ctx , pwd );

			/*	profile the difference over the sampled offsets only	*/
			int inact = 0;
			for( int j = 0 ; j < param.samples ; j++ )
			{
				const size_t o = ((size_t)j * ctx->num_bytes) / param.samples;
				if( ctx->enc_text[o] == ctx->enc_text2[o] )
				{
					results.inactive[j]++;
					inact++;
				}
			}
			n_inactive_total += (uint64_t)inact;

			/**
			 *  wide truncation: one trial with the difference confined to a small subset of bytes ? the classical truncated signature
			 */
			if( inact >= k_wide )
			{
				if( n_wide == 0 )
					wide_at = (int)b;
				n_wide++;
				if( b < 64 )
					results.wide_cnt[b]++;
			}
		}
	}

	/*	pooled z: excess-inactive, one-sided, one test per iteration	*/
	const double n_all = n_tot * (double)param.samples;
	const double mu_pool = n_all * p0;
	results.z_pool = ((double)n_inactive_total - mu_pool) / sqrt( mu_pool * (1.0 - p0) );

	/**
	 *  per-byte z: Binomial(n_tot, p0), one-sided excess; 512 tests per iteration, null max ~3.2 sigma, gate 5.0 wide safe
	 */
	results.mu_byte = n_tot * p0;
	results.sd_byte = sqrt( n_tot * p0 * (1.0 - p0) );

	for( int j = 0 ; j < param.samples ; j++ )
	{
		const double z = ((double)results.inactive[j] - results.mu_byte) / results.sd_byte;
		if( z > results.max_byte_z )
		{
			results.max_byte_z = z;
			results.byte_at = j;
		}
	}

	results.n_wide = n_wide;
	results.wide_at = wide_at;
	results.rc = (results.z_pool < 5.0 && results.max_byte_z < 5.0 && results.n_wide == 0);

	return results;
}

//	-------------------------------------------------------------------------------------	API
/**
 *	What: runs the truncated-differential suite for all three ciphers — fresh key material per iteration, one result per cipher, report on exit.
 *	WHY: maintain the battery loop — every suite in this battery follows the same round.
 *	NOTE: one trial costs the same as suite 1's — one random plaintext, one flip, two encryptions.
 */
bool ca_eval_truncated_differential( struct ca_context *const ctx , const struct ca_params param )
{
	struct result results[] =
	{
		  { 0 , 0.0 , 0.0 , 0.0 , 0.0 , 0 , 0 , 0, { 0 } , { 0 } , false }
		, { 1 , 0.0 , 0.0 , 0.0 , 0.0 , 0 , 0 , 0, { 0 } , { 0 } , false }
		, { 2 , 0.0 , 0.0 , 0.0 , 0.0 , 0 , 0 , 0, { 0 } , { 0 } , false }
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
			/**
			 *  fresh result per iteration - no stale maxima (house rule, per the differential-suite TODO)
			 */
			struct result r = { i , 0.0 , 0.0 , 0.0 , 0.0 , 0 , 0 , 0, { 0 } , { 0 } , false };
			const struct result res = eval_truncated_differential( ctx , param , pwd , r );

			trace_fmt( " %s: zPool=%.2f, maxByteZ=%.2f (byte %d), wide=%u"
				, cipher_names[i] , res.z_pool , res.max_byte_z , res.byte_at , res.n_wide );

			count += 1;
			ca_end_eval( i , ctx , res.rc );
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too

			/**
			 *  on FAIL: per-byte excess and the input bits carrying wide-truncation events - the candidate list for a manual differential
			 */
			if( !res.rc )
			{
				trace_fmt( "  bitvector map:" );
				for( int j = 0 ; j < param.samples ; j++ )
				{
					const double z = ((double)res.inactive[j] - res.mu_byte) / res.sd_byte;
					if( z > 3.0 )
						trace_fmt( " byte%d=%.1f" , j , z );
				}
				for( size_t b = 0 ; b < param.diff_bits && b < 64 ; b++ )
					if( res.wide_cnt[b] > 0 )
						trace_fmt( " b%zd:%u wide" , b , res.wide_cnt[b] );
				trace_fmt( "\n" );
			}

			/*	aggregate the worst case across iterations; z's are one-sided excess statistics, so plain max is correct here (no zero-floor issue — that bit us in the impossible suite's zNever)	*/
			if( fabs( res.z_pool ) > fabs( results[i].z_pool ) )
				results[i].z_pool = res.z_pool;
			if( res.max_byte_z > results[i].max_byte_z )
			{
				results[i].max_byte_z = res.max_byte_z;
				results[i].byte_at = res.byte_at;
			}
			results[i].n_wide = max( results[i].n_wide , res.n_wide );
			if( res.n_wide > 0 )
				results[i].wide_at = res.wide_at;
		}
	}

	//	Log report
	FILE *fd = fopen( CRYPTANALYSIS_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		char tmp2[20] = { 0 };
		fprintf( fd , "------\n %-30.30s %14.14s | %15s | %15s | %12s | %15s | %-13s\n"
			, "Truncated diff" , ca_qty_size( ctx , tmp2 ) , "z pool" , "max byte z" , "at byte" , "wide events" , "Status" );
		fprintf( fd , " ----------------------------------------------|-----------------|-----------------|--------------|-----------------|---------------\n" );

		for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
			fprintf( fd , " %45.45s | %15.2f | %15.2f | %12d | %15u | %-13.13s\n"
				, cipher_names[i] , results[i].z_pool , results[i].max_byte_z
				, results[i].byte_at , results[i].n_wide
				, ca_passed( i , ctx ) ? "PASS" : "**FAIL" );
		fclose( fd );
	}
	return ans;
}
