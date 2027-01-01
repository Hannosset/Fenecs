/**
 *  PROJECT Shangri-La Network
 *    @file ca_10_div_prop_cube_attacks.c
 *   @brief DIVISION PROPERTY / CUBE ATTACKS SUITE (algebraic-degree screen).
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
 *	What: per cube, three random plaintext bit positions; per key, the 8 cube points are encrypted and the sampled ciphertext bytes XOR-accumulated —
 *		per sampled byte the 8 values form the superpoly's truth table in the cube variables.
 *	WHY: score whether low-degree algebraic structure is reachable — cube attacks recover key bits from low-degree superpolys, and a random function is degree 3 almost everywhere at d = 3, so this screens grossly degenerate structure.
 *	Null: every full-cube sum is uniform — zero with p = 1/256 per byte.
 *	Signals, one-sided:
 *		ZERO-SUM excess (main): pooled z, gate 5.0; per-byte exact binomial tail x Bonferroni <= CA_ALPHA, z display only.
 *		WIDE: one trial with >= k zero-sum bytes, Poisson budget-calibrated; any occurrence flags.
 *		AFFINE: all six second-order face sums zero at a byte — degree <= 1 superpoly, the cube-attack entry point.
 *		CONSTANT: all 8 values equal at a byte — degree 0; the byte ignores every cube bit; a subset of affine.
 *		KEY-INVARIANT: the cube sum identical under all keys — degree-0 superpoly in the key space, the exploitable signature.
 *		FULL-ZERO accumulator: the integral signature — cross-check against the integral suite. Any occurrence is a measurement, never a fault.
 *	COST: cubes x keys x 2^d = 320 encryptions per cipher per iteration — the cheapest structural suite in the battery.
 *	CAVEATS: d fixed at 3 — real cube attacks need d >= 16, out of budget.
 *		Nulls per byte: key-invariant ~(1/256)^4, affine ~(1/256)^5 or smaller, constant ~(1/256)^7 — occurrences are real structure. Samples capped at MAX_CUBE_SAMPLES.
 */

#define MAX_CUBE_SAMPLES	512
#define CUBE_DIM			3
#define CUBE_POINTS			( 1 << CUBE_DIM )
#define LANE_BUCKETS		64

 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;							/* cipher index — the report keys its section by it */
	double z_pool;						/* pooled zero-sum z — the per-iteration PASS/FAIL gate (5.0) */
	double max_byte_z;					/* worst per-byte excess z — DISPLAY ONLY */
	double mu_byte;						/* null mean per sampled byte */
	double sd_byte;						/* null sd per sampled byte */
	int byte_at;						/* sampled byte carrying the worst z */
	uint32_t n_wide;					/* trials with >= k zero-sum bytes */
	uint32_t n_full;					/* full-zero accumulators — integral signature */
	uint32_t n_affine;					/* degree <= 1 superpolys (cube-attack entry) */
	uint32_t n_const;					/* degree-0 superpolys (subset of affine) */
	uint32_t n_kinv;					/* bytes with a key-invariant cube sum */
	uint64_t n_zero_total;				/* raw zero-sum count — the harness check reads it */
	uint32_t zeros[MAX_CUBE_SAMPLES];	/* per sampled byte: zero-sum count over all trials */
	uint32_t kinv[MAX_CUBE_SAMPLES];	/* per sampled byte: cubes with a key-invariant sum */
	uint32_t wide_cnt[LANE_BUCKETS];	/* wide events per word of the first zero byte */
	int flag_pos;						/* sampled byte of the first wide/signature event */
	bool rc;							/* per-iteration verdict */
	bool byte_flag;						/* exact-test flag (policy); max_byte_z is display-only */
};

//	-------------------------------------------------------------------------------------	LOCAL INLINE

/**	WHAT: set the d cube bits to the pattern's values, in place.
	WHY : 
 */
static inline void set_pattern( struct ca_context *const ctx , const int *const pos , const uint8_t pattern )
{
	for( int i = 0 ; i < CUBE_DIM ; i++ )
	{
		const size_t byte = (size_t)pos[i] >> 3;
		const uint8_t mask = (uint8_t)(1u << (pos[i] & 7));
		if( (pattern >> i) & 1 )
			ctx->text[byte] |= mask;
		else
			ctx->text[byte] &= (uint8_t)(~mask);
	}
}

/**	WHAT: one-line experiment description — budget, gates, nulls, signals.
	WHY : 
 */
static inline void trace_header( struct ca_context *const ctx , const struct ca_params param )
{
	char tmp[20] = { 0 };
	format_size( ctx->num_bytes , tmp , sizeof( tmp ) );
	trace_fmt( ": Cube: Data %s, %d cubes x %d keys, d = %d (%d encryptions per cube-key: %d total), %d sampled bytes\n"
		, tmp , (int)param.cubes , (int)param.keys , CUBE_DIM , CUBE_POINTS
		, (int)(param.cubes * param.keys * CUBE_POINTS)
		, param.samples > MAX_CUBE_SAMPLES ? MAX_CUBE_SAMPLES : (int)param.samples );
	trace_fmt( "  - Null: full-cube sum zero at p = 1/256 per byte (random permutation).\n" );
	trace_fmt( "  Per-byte: exact binomial tail, Bonferroni x samples, alpha %.3f; pooled: gate 5.0. z-scores DISPLAY ONLY.\n" , CA_ALPHA);
	trace_fmt( "  Wide: >= k zero-sum bytes per trial (Poisson, budget-calibrated); any occurrence flags.\n" );
	trace_fmt( "  Signatures: affine (degree <= 1), constant (degree 0), key-invariant sum, full-zero accumulator — any occurrence is a measurement.\n" );
	trace_fmt( "  d fixed at 3: screens gross degeneracy only; real cube attacks need d >= 16 (out of budget).\n\n" );
}

/**	WHAT: score one cube-key trial — per byte: full-cube XOR (zero?),
	six second-order face XORs (all zero?), equality of the 8 point values.
*/
static uint32_t score_cube( struct result *const r , const uint8_t point_s[][MAX_CUBE_SAMPLES] ,const uint8_t *const full_s , const size_t samples , int *const first_zero )
{
	static const int third[3] = { 2 , 1 , 0 };		/* the bit NOT varied by each pair */
	uint32_t zeros = 0;
	*first_zero = -1;

	for( int b = 0 ; b < samples ; b++ )
	{
		if( full_s[b] == 0 )
		{
			r->zeros[b]++;
			r->n_zero_total++;
			zeros++;
			if( *first_zero < 0 )
				*first_zero = b;
		}

		uint8_t v[CUBE_POINTS];
		for( int j = 0 ; j < CUBE_POINTS ; j++ )
			v[j] = point_s[j][b];

		/*	WHAT: the six second-order face sums. 
		*/
		int faces_zero = 1;
		for( int p = 0 ; p < 3 && faces_zero ; p++ )
			for( int k = 0 ; k < 2 && faces_zero ; k++ )
			{
				uint8_t fs = 0;
				for( int m = 0 ; m < CUBE_POINTS ; m++ )
					if( ((m >> third[p]) & 1) == k )
						fs ^= v[m];
				if( fs != 0 )
					faces_zero = 0;
			}
		if( faces_zero )
		{
			r->n_affine++;
			if( r->flag_pos < 0 )
				r->flag_pos = b;
		}

		/*	WHAT: equality of all 8 point values. 
		*/
		int all_eq = 1;
		for( int j = 1 ; j < CUBE_POINTS && all_eq ; j++ )
			all_eq = (v[j] == v[0]);
		if( all_eq )
		{
			r->n_const++;
			if( r->flag_pos < 0 )
				r->flag_pos = b;
		}
	}

	/*	WHAT: full-zero accumulator check. 
	 */
	if( zeros == (uint32_t)samples )
		r->n_full++;

	return zeros;
}
/**	WHAT: the suite body — cubes x keys trials of 8-point cubes, scored against the house null; verdict per iteration.
 */
static struct result eval_div_prop_cube_attacks( struct ca_context *const ctx , const struct ca_params param , struct result results )
{
	const size_t trials_total = param.cubes * param.keys;
	const int k_wide = wide_threshold( (double)param.samples / 256.0 , (double)trials_total );
	const double E = (double)trials_total * (double)param.samples / 256.0;

	static uint8_t point_s[CUBE_POINTS][MAX_CUBE_SAMPLES];
	static uint8_t full_s[MAX_CUBE_SAMPLES];
	static uint8_t kinv_ref[MAX_CUBE_SAMPLES];
	static bool kinv_ok_b[MAX_CUBE_SAMPLES];
	static bool kinv_live[MAX_CUBE_SAMPLES];
	const uint64_t nbits = (uint64_t)ctx->num_bytes * 8;
	size_t count = 0;

	const char *const max_iteration = init_progress( param.cubes * param.keys * CUBE_POINTS );

	for( size_t c = 0 ; c < param.cubes ; c++ )
	{
		/*	WHAT: d random bit positions. */
		int pos[CUBE_DIM];
		for( int i = 0 ; i < CUBE_DIM ; i++ )
		{
			uint64_t rr;
			bool dup;
			do
			{
				fill_random( (uint8_t *)&rr , sizeof( rr ) );
				pos[i] = (int)(rr % nbits);
				dup = false;
				for( int j = 0 ; j < i && !dup ; j++ )
					dup = (pos[j] == pos[i]);
			} while( dup );
		}

		memset( kinv_ok_b , 1 , (size_t)param.samples );		/* per-cube key-invariance tracking */
		memset( kinv_live , 1 , (size_t)param.samples );		/* per-cube key-invariance tracking */

		for( size_t k = 0 ; k < param.keys ; k++ )
		{
			/*	WHAT: fresh random key + fresh base plaintext per trial.*/
			uint64_t key[8];
			fill_random( (uint8_t *)key , sizeof( key ) );
			ca_gen_input( ctx );

			/*	What: encrypts all 8 combinations of 3 plaintext bits under one key 
					and collects the sampled ciphertext bytes (the positions named by the samples parameter) into point_s[0..7] — one snapshot per combination.
				WHY: point_s feeds provide the meaningful information to answer the question:
					does the cipher's behavior there look like random noise, or does it follow a simple, describable pattern?
			*/
			for( int j = 0 ; j < CUBE_POINTS ; j++ )
			{
				ca_processing( ctx , update_progress( ++count , max_iteration ) );
				set_pattern( ctx , pos , (uint8_t)j );
				ca_encode( results.cipher , ctx , key );
				pick_sampled( ctx , ctx->enc_text , point_s[j] , param.samples );
			}

			/*	WHAT: full-cube sum per byte; key-invariance bookkeeping.			*/
			for( int b = 0 ; b < param.samples ; b++ )
			{
				uint8_t full = 0;
				for( int j = 0 ; j < CUBE_POINTS ; j++ )
					full ^= point_s[j][b];
				full_s[b] = full;
				if( k == 0 )
				{
					kinv_ref[b] = full;
					kinv_live[b] = (full != 0);		/* zero under every key is zero by definition — covered by full/zeros */
				}
				else if( full != kinv_ref[b] )
					kinv_ok_b[b] = false;
			}

			int first_zero = -1;
			const uint32_t zeros = score_cube( &results , point_s , full_s , param.samples , &first_zero );

			/* DIAG: a full-zero trial is either a degenerate cube (duplicate position, harness) or real degree-2 structure (cipher). 
				The dump decides: 4 distinct values in pairs -> degenerate; 8 distinct summing to zero -> structure. 
			*/
			if( zeros == (uint32_t)param.samples )
			{
				trace_fmt( "    [DIAG] full-zero cube: cube %zu pos { %d, %d, %d }%s, key %zu, enc_len %zu\n"
					, c , pos[0] , pos[1] , pos[2]
					, (pos[0] == pos[1] || pos[0] == pos[2] || pos[1] == pos[2]) ? "  <-- DUPLICATE POSITION" : ""
					, k , ctx->enc_len );
				for( int b = 0 ; b < 4 ; b++ )
				{
					trace_fmt( "      byte %d:" , b );
					for( int j = 0 ; j < CUBE_POINTS ; j++ )
						trace_fmt( " %02x" , point_s[j][b] );
					trace_fmt( "\n" );
				}
			}

			/*	WHAT: wide event — one trial with >= k zero-sum bytes.			*/
			if( zeros >= (uint32_t)k_wide )
			{
				results.n_wide++;
				if( first_zero >= 0 )
					results.wide_cnt[first_zero * LANE_BUCKETS / param.samples]++;
			}
		}

		for( int b = 0 ; b < param.samples ; b++ )
			if( kinv_ok_b[b] )
			{
				results.kinv[b]++;
				results.n_kinv++;
				if( results.flag_pos < 0 )
					results.flag_pos = b;
			}
	}

	/*	WHAT: pooled gate — total zero sums vs Poisson expectation.	*/
	results.z_pool = ((double)results.n_zero_total - E) / sqrt( E );

	/*	WHAT: per-byte exact binomial tail, Bonferroni x samples.	*/
	const uint32_t n = (uint32_t)trials_total;
	const double p0 = 1.0 / 256.0;
	results.mu_byte = (double)n * p0;
	results.sd_byte = sqrt( (double)n * p0 * (1.0 - p0) );
	for( int b = 0 ; b < param.samples ; b++ )
	{
		if( results.zeros[b] == 0 )
			continue;
		const double z = ((double)results.zeros[b] - results.mu_byte) / results.sd_byte;
		if( z > results.max_byte_z )
		{
			results.max_byte_z = z;
			results.byte_at = b;
		}
		if( binom_tail_ge( n , p0 , results.zeros[b] ) * (double)param.samples <= CA_ALPHA )
			results.byte_flag = true;
	}

	results.rc = !(results.byte_flag || results.z_pool > 5.0 || results.n_wide > 0 ||
		results.n_full > 0 || results.n_affine > 0 || results.n_const > 0 || results.n_kinv > 0);

	return results;
}

/**
 *	What: sets the three cube bits to the pattern's values, in place.
 *	WHY: each cube point is the same message with only the cube bits set — this writes the pattern for one point.
 */
bool ca_eval_div_prop_cube_attacks( struct ca_context *const ctx , const struct ca_params param )
{
	static struct result results[] =
	{
		  { 0 , 0.0 , 0.0 , 0.0 , 0.0 , -1 , 0 , 0 , 0 , 0 , 0 , 0 , { 0 } , { 0 } , { 0 } , -1 , false , false }
		, { 1 , 0.0 , 0.0 , 0.0 , 0.0 , -1 , 0 , 0 , 0 , 0 , 0 , 0 , { 0 } , { 0 } , { 0 } , -1 , false , false }
		, { 2 , 0.0 , 0.0 , 0.0 , 0.0 , -1 , 0 , 0 , 0 , 0 , 0 , 0 , { 0 } , { 0 } , { 0 } , -1 , false , false }
	};
	bool ans = true;
	const double E = param.cubes * param.keys * (double)param.samples / 256.0;
	const int samples = param.samples > MAX_CUBE_SAMPLES ? MAX_CUBE_SAMPLES : (int)param.samples;

	/**
	 *	What: writes the experiment's description into the trace — budget, gates, nulls and the signal list.
	 *	WHY: the trace's readers get the numbers' meaning without opening the source.
	 */
	for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
	{
		const int ci = results[i].cipher;
		memset( &results[i] , 0 , sizeof( results[i] ) );
		results[i].cipher = ci;
	}

	trace_header( ctx , param );

	uint16_t count = 0;
	uint32_t iters = 0;
	while( ctx->keepon && count < (size_t)ctx->num_tests * 3 )		/* one per cipher per pass */
	{
		for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			/*	fresh result per iteration — no stale maxima (house rule)	*/
			struct result r = { i , 0.0 , 0.0 , 0.0 , 0.0 , -1 , 0 , 0 , 0 , 0 , 0 , 0 , { 0 } , { 0 } , { 0 } , -1 , false , false };
			const struct result res = eval_div_prop_cube_attacks( ctx , param , r );

			trace_fmt( "    %s: zPool=%+.2f, maxByteZ=%.2f (byte %d), zeros=%llu/%d, wide=%u, full=%u, aff=%u, const=%u, kinv=%u"
				, cipher_names[i]
				, res.z_pool , res.max_byte_z , res.byte_at
				, (unsigned long long)res.n_zero_total , (int)E
				, res.n_wide , res.n_full , res.n_affine , res.n_const , res.n_kinv
			);

			uint32_t lanes_used = 0;
			for( int l = 0 ; l < LANE_BUCKETS ; l++ )
				lanes_used += (res.wide_cnt[l] != 0);
			if( res.n_wide || res.flag_pos >= 0 )
				trace_fmt( "  first event at sampled byte %d; lanes used %u/%d\n" , res.flag_pos , lanes_used , LANE_BUCKETS );

			/**
			 *	What: scores one cube-key trial per sampled byte — the full-cube sum, the six second-order face sums, the equality of the 8 point values.
			 *	WHY: these three checks are the zero-sum, affine and constant signals — the trial's whole contribution to the tallies comes from here.
			 */
			results[i].n_zero_total += res.n_zero_total;
			results[i].n_wide += res.n_wide;
			results[i].n_full += res.n_full;
			results[i].n_affine += res.n_affine;
			results[i].n_const += res.n_const;
			results[i].n_kinv += res.n_kinv;
			for( int b = 0 ; b < param.samples ; b++ )
				results[i].zeros[b] += res.zeros[b];
			iters++;

			count += 1;
			ca_end_eval( i , ctx , res.rc );
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too
		}
	}

	/**
	 *	What: one iteration's measurement for one cipher — runs the cubes x keys trials of 8-point cubes and scores them against the house null.
	 *	WHY: the suite's verdict is the proportion of iterations free of an algebraic-degree signature — this delivers one measurement per iteration.
	 */
	const double E_pool = (double)iters * E;
	for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
	{
		results[i].z_pool = ( (double)results[i].n_zero_total - E_pool ) / sqrt( E_pool );
		const uint32_t n_pool = (uint32_t)( (double)iters * (double)( param.cubes * param.keys ) );
		results[i].mu_byte = (double)n_pool / 256.0;
		results[i].sd_byte = sqrt( results[i].mu_byte * ( 1.0 - 1.0 / 256.0 ) );
		for( int b = 0 ; b < param.samples ; b++ )
		{
			if( results[i].zeros[b] == 0 )
				continue;
			const double z = ( (double)results[i].zeros[b] - results[i].mu_byte ) / results[i].sd_byte;
			if( z > results[i].max_byte_z )
			{
				results[i].max_byte_z = z;
				results[i].byte_at = b;
			}
			if( binom_tail_ge( n_pool , 1.0 / 256.0 , results[i].zeros[b] ) * (double)param.samples <= CA_ALPHA )
				results[i].byte_flag = true;
		}
	}

	FILE *const fd = fopen( CRYPTANALYSIS_REPORT_FILE , "a" );
	if( fd != NULL )
	{
		char tmp2[20] = { 0 };

		fprintf( fd , "------\n %-30.30s %14.14s | %8s | %15s | %9s | %9s | %8s | %8s | %8s | %-13s\n"
			, ctx->label , ca_qty_size( ctx , tmp2 ) , "z pool" , "max byte z" , "zeros" , "wide/full" , "aff" , "const" , "kinv" , "Status" );
		fprintf( fd , " ----------------------------------------------|-%8s-|-%15s-|-%9s-|-%9s-|-%8s-|-%8s-|-%8s-|-%-13s\n"
			, "--------" , "---------------" , "--------" , "--------" , "--------" , "--------" , "--------" , "-------------" );

		for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
			fprintf( fd , " %45s | %8.2f | %6.2f (% 6d) | %4zu/% 3d | % 4u/% 4u | % 8u | % 8u | % 8u | %-13s\n"
				, cipher_names[i] , results[i].z_pool , results[i].max_byte_z , results[i].byte_at
				, (size_t)results[i].n_zero_total , (int)( E_pool + 0.5 )
				, results[i].n_wide , results[i].n_full
				, results[i].n_affine , results[i].n_const , results[i].n_kinv
				, ca_passed( i , ctx ) ? "PASS" : "**FAIL"
			);
		fclose( fd );
	}
	return ans;
}
