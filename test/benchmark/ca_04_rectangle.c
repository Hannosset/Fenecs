/**
 *  PROJECT Shangri-La Network
 *    @file ca_04_rectangle.c
 *   @brief CRYPTANALYSIS SUITE 4 — RECTANGLE (amplified boomerang, non-adaptive quartet screen).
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
 *	What: for each of diff_bits input bit positions, runs diff_s quartets — two plaintext pairs sharing the same one-bit top difference —
 *		and per sampled byte scores how often the two output differences agree.
 *	WHY: score whether the cipher confines a second-order difference — a word where the difference-of-differences cancels is a rectangle signal.
 *	Null: the two output differences agree at a byte with p0 = 1/256, the same null family as the truncated and impossible suites.
 *	Signals: per-byte excess equality (gate 5.0); always-equal byte (ANY occurrence flags); wide closure — a quartet with >= k equal bytes, Poisson-calibrated.
 *	NOTE: the adaptive boomerang needs E^-1 on chosen data — the Fenecs API binds ciphertext integrity (Trivium MAC + plaintext hash),
 *		so a tampered container cannot be decrypted by design; the quartet recovers the same second-order signal with encryption only.
 *	CAVEAT: the two pairs share the key and the top difference — the statistics stay honest under shared-keying,
 *		and the amplification cost (the middle difference must match by chance) is the price of that honesty.
 */

#define MAX_BOOM_SAMPLES	1024

 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;
	double z_pool;			/* pooled excess-equality z (verdict statistic) */
	double max_byte_z;		/* worst per-byte excess-equality z */
	double mu_byte;
	double sd_byte ;
	int byte_at;			/* sampled byte carrying the worst per-byte z */
	uint32_t n_wide;		/* wide-closure events (any occurrence flags) */
	int wide_at;			/* input bit of the first wide-closure event */
	uint32_t n_always;		/* always-equal bytes — deterministic truncated word */
	int always_at;			/* sampled byte of the first always-equal observation */
	uint64_t n_eq_total;	/* raw equality count — the harness checks read it */
	uint32_t eq_cnt[MAX_BOOM_SAMPLES];	/* per sampled byte: quartets with equal difference byte */
	uint32_t wide_cnt[64];				/* wide-closure events per input bit — the lane map */
	bool harness;			/* true on HARNESS FAULT: NOT a measurement — the
							caller must skip ca_end_eval and stop loudly */
	bool rc;				/* per-iteration verdict */
};

//	-------------------------------------------------------------------------------------	LOCAL INLINE
/**
 *	What: writes the experiment's description into the trace — parameters and all three gates.
 *	WHY: the trace's readers get the numbers' meaning without opening the source.
 */
static inline void trace_header( struct ca_context *const ctx , const struct ca_params param )
{
	char tmp[20] = { 0 };
	format_size( ctx->num_bytes , tmp , sizeof( tmp ) );

	const double n_tot = (double)param.diff_bits * (double)param.diff_s;
	const double p0 = 1.0 / 256.0;
	const double lam_byte = n_tot * p0;					/* per-byte null mean */
	const double lam_trial = (double)param.samples * p0;	/* per-quartet closure count, Poisson */
	const int k_wide = wide_threshold( lam_trial , n_tot );

	trace_fmt( ": Rectangle: Data %s, %d input bits x %d quartets, byte-closure profile over %d sampled bytes\n"
		, tmp , param.diff_bits , param.diff_s , param.samples );
	trace_fmt( "  - Null: the two output differences agree at a byte with p = 1/256 (uniform distinct).\n" );
	trace_fmt( "  Per-byte: null mean %.1f equal bytes per byte over %d quartets; excess gate 5.0\n" , lam_byte , (int)n_tot );
	trace_fmt( "    (null max over %d bytes ~3.2 sigma). One-sided: excess equality only —\n" , param.samples );
	trace_fmt( "    the deficit side carries no signal (uniform distinct pair).\n" );
	trace_fmt( "  Pooled: gate 5.0 over %d tests.\n" , (int)n_tot );
	trace_fmt( "  Wide closure: a quartet with >= %d equal bytes flags\n" , k_wide );
	trace_fmt( "    (Poisson(%.2f) tail x %d quartets <= CA_ALPHA). Always-equal byte: ANY occurrence flags.\n\n" , lam_trial , (int)n_tot );
	trace_fmt( "  Encryption only: the Fenecs API binds ciphertext integrity (Trivium MAC + plaintext\n" );
	trace_fmt( "  hash), so the adaptive boomerang is unavailable by design — this is the non-adaptive\n" );
	trace_fmt( "  variant of the same second-order signal.\n\n" );
}

//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
/**
 *	What: one iteration's measurement for one cipher — runs the diff_bits x diff_s quartets and scores the per-byte equality profile.
 *	WHY: the suite's verdict is the proportion of iterations free of a rectangle signature — this delivers one measurement per iteration.
 *	NOTE: pure computation — the caller owns every trace line and the verdict policy.
 */
static struct result eval_rectangle( struct ca_context *const ctx , const struct ca_params param , const uint64_t pwd[8] , struct result results )
{
	const size_t num_bytes = ctx->num_bytes;
	const size_t num_bits = num_bytes * 8;
	const double p0 = 1.0 / 256.0;
	const double n_q = (double)param.diff_bits * (double)param.diff_s;

	const int k_wide = wide_threshold( (double)param.samples * p0 , n_q );
	const char *const max_iteration = init_progress( param.diff_bits * param.diff_s );
	size_t count = 0;
	uint32_t n_wide = 0 , n_always = 0;
	int wide_at = 0 , always_at = 0;
	uint64_t n_eq_total = 0;

	struct ca_context *const ctx2 = duplicate_context( ctx );
	if( ctx2 == NULL )
		return results;

	for( size_t b = 0 ; b < param.diff_bits ; b++ )
	{
		/*	swept input bit, evenly spread over the PAYLOAD only (num_bytes, not total_bits — no enc_text slack)	*/
		const size_t pos = (b * num_bits) / param.diff_bits;

		for( int s = 0 ; s < param.diff_s ; s++ )
		{
			ca_processing( ctx , update_progress( ++count , max_iteration ) );

			/*	--- left pair: P1, P2 = P1 XOR _alpha -> C1, C2 ---	*/
			ca_gen_input( ctx );
			ca_duplicate_input( ctx );
			ctx->text2[pos / 8] ^= (uint8_t)(1u << (pos % 8));
			ca_encode( results.cipher , ctx , pwd );		

			/*	--- right pair: P3, P4 = P3 XOR _alpha -> C3, C4 ---	*/
			ca_gen_input( ctx2 );
			ca_duplicate_input( ctx2 );
			ctx2->text2[pos / 8] ^= (uint8_t)(1u << (pos % 8));
			ca_encode( results.cipher , ctx2 , pwd );		/* C3 = enc_text */

			/*	score: byte j closes iff the two output differences agree there	*/
			int eqs = 0;
			for( int j = 0 ; j < param.samples ; j++ )
			{
				const size_t o = ((size_t)j * num_bytes) / param.samples;
				if( (ctx->enc_text[o] ^ ctx2->enc_text[o]) == (ctx->enc_text2[o] ^ ctx2->text[o]) )		/* C3 XOR C1 EQ C4 XOR C2	*/
				{
					results.eq_cnt[j]++;
					eqs++;
				}
			}
			n_eq_total += (uint64_t)eqs;

			/*	wide closure: one quartet whose difference-of-differences is confined — the rectangle counterpart of the truncated suite's wide-truncation event	
			*/
			if( eqs >= k_wide )
			{
				if( n_wide == 0 )
					wide_at = (int)b;
				n_wide++;
				if( b < 64 )
					results.wide_cnt[b]++;
			}
		}
	}

	/*	free the snapshot: duplicate_context owns exactly two buffers	*/
	ca_end( ctx2 );

	/*	pooled z: excess-equality, one-sided, one test per iteration	*/
	const double n_all = n_q * (double)param.samples;
	const double mu_pool = n_all * p0;
	results.z_pool = ((double)n_eq_total - mu_pool) / sqrt( mu_pool * (1.0 - p0) );

	/*	per-byte z: Binomial(n_q, p0), one-sided excess; `samples` tests
		per iteration, null max ~3.2 sigma, gate 5.0 wide safe	*/
	results.mu_byte = n_q * p0;
	results.sd_byte = sqrt( n_q * p0 * (1.0 - p0) );

	for( int j = 0 ; j < param.samples ; j++ )
	{
		if( results.eq_cnt[j] == (uint32_t)param.diff_bits * (uint32_t)param.diff_s )
		{
			if( n_always == 0 )
				results.always_at = (int)j;
			n_always++;
		}
		const double z = ((double)results.eq_cnt[j] - results.mu_byte) / results.sd_byte;
		if( z > results.max_byte_z )
		{
			results.max_byte_z = z;
			results.byte_at = j;
		}
	}
	results.n_always = (int)n_always;

	results.n_wide = n_wide;
	results.wide_at = wide_at;
	results.n_eq_total = n_eq_total;

	/*	verdict ONLY — the harness checks and all tracing live in the caller	*/
	results.rc = (results.z_pool < 5.0 && results.max_byte_z < 5.0 && results.n_wide == 0 && results.n_always == 0);

	return results;
}

//	-------------------------------------------------------------------------------------	API
/**
 *	What: runs the rectangle suite for all three ciphers — one fresh key per iteration, one result per cipher, report on exit.
 *	WHY: maintain the battery loop — every suite in this battery follows the same round.
 */
bool ca_eval_rectangle( struct ca_context *const ctx , const struct ca_params param )
{
	struct result results[] =
	{
		  { 0 , 0.0 , 0.0 , 0.0 , 0.0 , 0 , 0 , 0 , 0 , 0 , 0 , { 0 } , { 0 } , false , false }
		, { 1 , 0.0 , 0.0 , 0.0 , 0.0 , 0 , 0 , 0 , 0 , 0 , 0 , { 0 } , { 0 } , false , false }
		, { 2 , 0.0 , 0.0 , 0.0 , 0.0 , 0 , 0 , 0 , 0 , 0 , 0 , { 0 } , { 0 } , false , false }
	};
	bool ans = true;

	const double n_q = (double)param.diff_bits * (double)param.diff_s;

	trace_header( ctx , param );

	uint16_t count = 0;
	while( ctx->keepon && count < ctx->num_tests * 40 )
	{
		uint64_t pwd[8];
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );	// new key material per iteration

		for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			/*	fresh result per iteration — no stale maxima (house rule,
				per the differential-suite TODO)	*/
			struct result r = { i , 0.0 , 0.0 , 0.0 , 0.0 , 0 , 0 , 0 , 0 , 0 , 0 , { 0 } , { 0 } , false , false };
			const struct result res = eval_rectangle( ctx , param , pwd , r );

			/*	statistics line WITHOUT a trailing newline — ca_end_eval
				appends " -> PASS/FAIL" to the same line	*/
			trace_fmt( " %s: zPool=%.2f, maxByteZ=%.2f (byte %d), wide=%u, always=%u"
				, cipher_names[i] , res.z_pool , res.max_byte_z , res.byte_at , res.n_wide , res.n_always );
			
			count += 1;
			ca_end_eval( i , ctx , res.rc );
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too

			/*	on FAIL: per-byte excess, always-equal bytes and the input bits carrying wide-closure events — the candidate list for a manual miss-in-the-middle derivation	
			*/
			if( !res.rc )
			{
				trace_fmt( "  word map:" );
				for( int j = 0 ; j < param.samples ; j++ )
				{
					const double z = ((double)res.eq_cnt[j] - res.mu_byte) / res.sd_byte;
					if( z > 3.0 )
						trace_fmt( " byte%d=%.1f" , j , z );
				}
				if( res.n_always > 0 )
					trace_fmt( " ALWAYS@%d(x%u)" , res.always_at , res.n_always );
				for( size_t b = 0 ; b < param.diff_bits && b < 64 ; b++ )
					if( res.wide_cnt[b] > 0 )
						trace_fmt( " b%zd:%u wide" , b , res.wide_cnt[b] );
				trace_fmt( "\n" );
			}

			/*	aggregate the worst case across iterations; z's are one-sided excess statistics, so plain max is correct here (no zero-floor issue — that bit us in the impossible suite's zNever)	
			*/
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
			results[i].n_always = max( results[i].n_always , res.n_always );
			if( res.n_always > 0 )
				results[i].always_at = res.always_at;
		}
	}

	//	Log report
	FILE *fd = fopen( CRYPTANALYSIS_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		char tmp2[20] = { 0 };
		fprintf( fd , "------\n %-30.30s %14.14s | %15s | %15s | %12s | %15s | %15s | %-13s\n"
			, "Rectangle" , ca_qty_size( ctx , tmp2 ) , "z pool" , "max byte z" , "at byte" , "wide events" , "always bytes" , "Status" );
		fprintf( fd , " ----------------------------------------------|-----------------|-----------------|--------------|-----------------|-----------------|---------------\n" );

		for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
			fprintf( fd , " %45.45s | %15.2f | %15.2f | %12d | %15u | %15u | %-13.13s\n"
				, cipher_names[i] , results[i].z_pool , results[i].max_byte_z
				, results[i].byte_at , results[i].n_wide , results[i].n_always
				, ca_passed( i , ctx ) ? "PASS" : "**FAIL" );
		fclose( fd );
	}
	return ans;
}
