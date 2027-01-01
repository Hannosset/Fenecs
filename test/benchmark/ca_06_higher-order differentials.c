/**
 *  PROJECT Shangri-La Network
 *    @file ca_06_higher-order differentials.c
 *   @brief CRYPTANALYSIS SUITE 6 — HIGHER-ORDER DIFFERENTIAL (integral / sum-over-cube screen).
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
 *	What: for each order d = 1..3, runs hodiff_trials[d] trials — each trial draws d distinct input bits (a cube),
 *		encrypts all 2^d plaintexts and XORs the ciphertexts into an accumulator — and scores per sampled byte how often the accumulator byte is zero.
 *	WHY: score whether an algebraic property survives the XOR over 2^d ciphertexts — the integral attack's signature.
 *	Null: the XOR of 2^d distinct ciphertexts is uniform, so each sampled byte is inactive with p0 = 1/256.
 *	Signals: per-byte excess inactivity (exact binomial tail, Bonferroni over the sampled bytes);
 *		wide accumulator (>= k inactive bytes, Poisson-calibrated, ANY occurrence flags);
 *		full-zero accumulator (ALL sampled bytes zero — null probability ~2^-4096; if it ever fires it is a genuine measurement, never a fault).
 *	CAVEAT: three free bits over the message is a tiny cube — real integral attacks free entire words;
 *		this screen catches structure at byte-sum granularity only, it is not an integral-resistance proof.
 *	CAVEAT: trials within one iteration share the key — counts are correlated; conservative direction for the gates.
 */

#define MAX_HODIFF_SAMPLES	512
#define HODIFF_MAX_ORDER	3
#define LANE_BUCKETS		64

 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;
	/*	per order d = 1..3, index d-1	*/
	double z_pool[HODIFF_MAX_ORDER];		/* pooled excess-inactive z per order */
	double max_byte_z[HODIFF_MAX_ORDER];	/* worst per-byte excess-inactive z — DISPLAY ONLY */
	double mu_byte[HODIFF_MAX_ORDER];
	double sd_byte[HODIFF_MAX_ORDER];
	int byte_at[HODIFF_MAX_ORDER];			/* sampled byte carrying the worst z */
	uint32_t n_wide[HODIFF_MAX_ORDER];		/* wide accumulators (any occurrence flags) */
	uint32_t n_full_zero[HODIFF_MAX_ORDER];	/* full-zero accumulators — the integral signal */
	uint64_t n_zero_total[HODIFF_MAX_ORDER];/* raw inactive count — the harness check reads it */
	uint32_t flag_pos[HODIFF_MAX_ORDER][HODIFF_MAX_ORDER];	/* cube bits of the first flagged trial */
	uint32_t inactive[HODIFF_MAX_ORDER][MAX_HODIFF_SAMPLES];	/* per sampled byte: trials with accumulator byte zero */
	uint32_t wide_cnt[HODIFF_MAX_ORDER][LANE_BUCKETS];	/* wide events per word of the FIRST cube bit */
	bool rc;				/* per-iteration verdict (all enabled orders clean) */
	bool byte_flag[HODIFF_MAX_ORDER];	/* exact-test flag per order (policy); max_byte_z is display-only */
};

//	-------------------------------------------------------------------------------------	LOCAL INLINE

/**	One-line experiment description: budgets per order, all three gates. */
static inline void trace_header( struct ca_context *const ctx , const struct ca_params param )
{
	char tmp[20] = { 0 };
	format_size( ctx->num_bytes , tmp , sizeof( tmp ) );
	size_t enc_budget = 0;
	for( int d = 1 ; d <= HODIFF_MAX_ORDER ; d++ )
		enc_budget += ((size_t)1 << d) * param.hodiff_trials[d];

	trace_fmt( ": Higher-order: Data %s, orders 1-3 budgets %d/%d/%d trials (2^d encryptions each: %d total), %d sampled bytes\n"
		, tmp , (int)param.hodiff_trials[1] , (int)param.hodiff_trials[2] , (int)param.hodiff_trials[3] , (int)enc_budget , param.samples );
	trace_fmt( "  - Null: the XOR of 2^d ciphertexts is uniform; each sampled byte inactive with p = 1/256.\n" );
	trace_fmt( "  Per-byte: exact binomial tail (Binomial(T,1/256)), Bonferroni x %d bytes, alpha budget CA_ALPHA; pooled: gate 5.0 per order.\n" , param.samples );
	trace_fmt( "  Wide: an accumulator with >= k inactive bytes flags (Poisson, budget-calibrated per order).\n" );
	trace_fmt( "  Full-zero accumulator: ANY occurrence is the integral signature — a measurement, never a fault.\n" );
	trace_fmt( "  Cube positions drawn per trial (d distinct bits, deduped). Power caveat: 3 free bits over the\n" );
	trace_fmt( "  message is a tiny cube — this screens byte-sum structure only, not an integral-resistance proof.\n\n" );
}
/**
 *	What: draws d distinct input bit positions at random into cube_sampler.
 *	WHY: every trial needs its own cube — a repeated position would silently lower the order.
 */
static inline void create_cube_sampler( size_t cube_sampler[HODIFF_MAX_ORDER] , const size_t num_bits , const int d )
{
	uint64_t rnd[HODIFF_MAX_ORDER];
	fill_random( (uint8_t *)rnd , sizeof( rnd ) );
	for( int k = 0 ; k < d ; k++ )
	{
		size_t p = (size_t)(rnd[k] % (uint64_t)num_bits);
		for( int q = 0 ; q < k ; q++ )
			if( cube_sampler[q] == p )
			{
				p = (p + 1) % num_bits;
				q = -1;		/* recheck against all previous */
			}
		cube_sampler[k] = p;
	}
}
//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
/**
 *	What: one iteration's measurement for one cipher — draws the cubes, XORs all 2^d ciphertexts per trial, and scores the accumulators per order.
 *	WHY: the suite's verdict is the proportion of iterations free of an integral signature — this delivers one measurement per iteration.
 *	NOTE: pure computation — the caller owns every trace line and the verdict policy.
 */
static struct result eval_hodiff( struct ca_context *const ctx , const struct ca_params param , const uint64_t pwd[8] , struct result results )
{
	const size_t num_bits = ctx->num_bytes * 8;
	const double p0 = 1.0 / 256.0;

	const char *const max_iteration = init_progress( (size_t)param.hodiff_trials[1] + (size_t)param.hodiff_trials[2] + (size_t)param.hodiff_trials[3] );
	size_t count = 0;

	for( int d = 1 ; d <= HODIFF_MAX_ORDER ; d++ )
	{
		const size_t n_t = param.hodiff_trials[d];
		if( n_t == 0 )		/* order disabled (slot [0] is reserved — see header note) */
			continue;

		const int k_wide = wide_threshold( (double)param.samples * p0 , (double)n_t );
		const size_t n_combos = (size_t)1 << d;

		for( size_t t = 0 ; t < n_t ; t++ )
		{
			ca_processing( ctx , update_progress( ++count , max_iteration ) );

			/*	draw d DISTINCT input bit positions for this cube (a repeated position would silently lower the order)	*/
			size_t cube_sampler[HODIFF_MAX_ORDER];
			create_cube_sampler( cube_sampler , num_bits , d );

			/*	base point: mask 0	*/
			ca_gen_input( ctx );
			ca_encode( results.cipher , ctx , pwd );			/* C(P)	*/

			uint8_t acc[MAX_HODIFF_SAMPLES] = { 0 };
			for( int j = 0 ; j < param.samples ; j++ )
			{
				const size_t o = ((size_t)j * ctx->num_bytes) / param.samples;
				acc[j] = ctx->enc_text[o];
			}

			/*	the cube: XOR every other ciphertext into the accumulator	*/
			for( size_t m = 1 ; m < n_combos ; m++ )
			{
				ca_duplicate_input( ctx );
				for( int k = 0 ; k < d ; k++ )
					if( m & ((size_t)1 << k) )
						ctx->text2[cube_sampler[k] / 8] ^= (uint8_t)(1u << (cube_sampler[k] % 8));
				ca_encode( results.cipher , ctx , pwd );

				for( int j = 0 ; j < param.samples ; j++ )
				{
					const size_t o = ((size_t)j * ctx->num_bytes) / param.samples;
					acc[j] ^= ctx->enc_text2[o];
				}
			}

			/*	score the accumulator: inactive bytes, wide trial, full zero	*/
			int zeros = 0;
			for( int j = 0 ; j < param.samples ; j++ )
				if( acc[j] == 0 )
				{
					results.inactive[d - 1][j]++;
					zeros++;
				}
			results.n_zero_total[d - 1] += (uint64_t)zeros;

			if( zeros >= k_wide )
			{
				if( results.n_wide[d - 1] == 0 )
					for( int k = 0 ; k < d ; k++ )
						results.flag_pos[d - 1][k] = (uint32_t)cube_sampler[k];
				results.n_wide[d - 1]++;
				results.wide_cnt[d - 1][(cube_sampler[0] * LANE_BUCKETS) / num_bits]++;
			}

			bool all_zero = true;
			for( int j = 0 ; j < param.samples && all_zero ; j++ )
				all_zero = (acc[j] == 0);
			if( all_zero )
			{
				if( results.n_full_zero[d - 1] == 0 )
					for( int k = 0 ; k < d ; k++ )
						results.flag_pos[d - 1][k] = (uint32_t)cube_sampler[k];
				results.n_full_zero[d - 1]++;
			}
		}

		/*	pooled z: excess-inactive, one-sided, one test per order per iteration	*/
		const double n_cmp = (double)n_t * (double)param.samples;
		const double mu_pool = n_cmp * p0;
		results.z_pool[d - 1] = ((double)results.n_zero_total[d - 1] - mu_pool) / sqrt( mu_pool * (1.0 - p0) );

		/*	per-byte: exact binomial upper tail is POLICY; the z is display only	*/
		results.mu_byte[d - 1] = (double)n_t * p0;
		results.sd_byte[d - 1] = sqrt( (double)n_t * p0 * (1.0 - p0) );

		for( int j = 0 ; j < param.samples ; j++ )
		{
			const double z = ((double)results.inactive[d - 1][j] - results.mu_byte[d - 1]) / results.sd_byte[d - 1];
			if( z > results.max_byte_z[d - 1] )
			{
				results.max_byte_z[d - 1] = z;
				results.byte_at[d - 1] = j;
			}
			/*	exact per-byte flag: Bonferroni over the sampled bytes;
				z is display-only at small budgets (the z-lattice skips 5.0)	*/
			if( ca_binom_upper_tail( results.inactive[d - 1][j] , (uint32_t)n_t , p0 ) * (double)param.samples <= CA_ALPHA )
				results.byte_flag[d - 1] = true;
		}
	}

	/*	verdict over the ENABLED orders only — the caller owns all policy	*/
	results.rc = true;
	for( int d = 1 ; d <= HODIFF_MAX_ORDER ; d++ )
		if( param.hodiff_trials[d] > 0 )
			results.rc &= (results.z_pool[d - 1] < 5.0 && !results.byte_flag[d - 1] && results.n_wide[d - 1] == 0 && results.n_full_zero[d - 1] == 0);

	return results;
}

//	-------------------------------------------------------------------------------------	API
/**
 *	What: runs the higher-order suite for all three ciphers — one fresh key per iteration, one result per cipher, report on exit.
 *	WHY: maintain the battery loop — every suite in this battery follows the same round.
 */
bool ca_eval_hodiff( struct ca_context *const ctx , const struct ca_params param )
{
	struct result results[] =
	{
		  { 0 , { 0.0 , 0.0 , 0.0 } , { 0.0 , 0.0 , 0.0 } , { 0.0 , 0.0 , 0.0 } , { 0.0 , 0.0 , 0.0 }
			, { 0 , 0 , 0 } , { 0 , 0 , 0 } , { 0 , 0 , 0 } , { 0 , 0 , 0 }
			, { { 0 } , { 0 } , { 0 } } , { { 0 } , { 0 } , { 0 } } , { { 0 } , { 0 } , { 0 } } , false , { false } }
		, { 1 , { 0.0 , 0.0 , 0.0 } , { 0.0 , 0.0 , 0.0 } , { 0.0 , 0.0 , 0.0 } , { 0.0 , 0.0 , 0.0 }
			, { 0 , 0 , 0 } , { 0 , 0 , 0 } , { 0 , 0 , 0 } , { 0 , 0 , 0 }
			, { { 0 } , { 0 } , { 0 } } , { { 0 } , { 0 } , { 0 } } , { { 0 } , { 0 } , { 0 } } , false , { false } }
		, { 2 , { 0.0 , 0.0 , 0.0 } , { 0.0 , 0.0 , 0.0 } , { 0.0 , 0.0 , 0.0 } , { 0.0 , 0.0 , 0.0 }
			, { 0 , 0 , 0 } , { 0 , 0 , 0 } , { 0 , 0 , 0 } , { 0 , 0 , 0 }
			, { { 0 } , { 0 } , { 0 } } , { { 0 } , { 0 } , { 0 } } , { { 0 } , { 0 } , { 0 } } , false , { false } }
	};

	bool ans = true;

	trace_header( ctx , param );

	uint16_t count = 0;
	while( ctx->keepon && count < (size_t)ctx->num_tests * 3 )		/* one per cipher per pass */
	{
		uint64_t pwd[8];
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );	// new key material per iteration

		for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			/*	fresh result per iteration — no stale maxima (house rule)	*/
			struct result r = { i , { 0.0 , 0.0 , 0.0 } , { 0.0 , 0.0 , 0.0 } , { 0.0 , 0.0 , 0.0 } , { 0.0 , 0.0 , 0.0 }
				, { 0 , 0 , 0 } , { 0 , 0 , 0 } , { 0 , 0 , 0 } , { 0 , 0 , 0 }
				, { { 0 } , { 0 } , { 0 } } , { { 0 } , { 0 } , { 0 } } , { { 0 } , { 0 } , { 0 } } , false , { false } };
			const struct result res = eval_hodiff( ctx , param , pwd , r );

			/*	headline: worst byte over all ENABLED orders (the report does the same scan — the trace used to show order 1 only and hide a real word)	*/
			int best = -1;
			for( int d = 1 ; d <= HODIFF_MAX_ORDER ; d++ )
				if( param.hodiff_trials[d] > 0 && (best < 0 || res.max_byte_z[d - 1] > res.max_byte_z[best - 1]) )
					best = d;

			/*	statistics line WITHOUT a trailing newline — ca_end_eval appends the verdict; orders disabled print as skipped	*/
			trace_fmt( " %s: zPool o1=%.2f o2=%.2f o3=%.2f, maxByteZ=%.2f (o%d, byte %d), wide=%u/%u/%u, full0=%u/%u/%u"
				, cipher_names[i]
				, param.hodiff_trials[1] > 0 ? res.z_pool[0] : 0.0
				, param.hodiff_trials[2] > 0 ? res.z_pool[1] : 0.0
				, param.hodiff_trials[3] > 0 ? res.z_pool[2] : 0.0
				, best > 0 ? res.max_byte_z[best - 1] : 0.0 , best > 0 ? best : 0 , best > 0 ? res.byte_at[best - 1] : 0
				, res.n_wide[0] , res.n_wide[1] , res.n_wide[2]
				, res.n_full_zero[0] , res.n_full_zero[1] , res.n_full_zero[2] );

			count += 1;
			ca_end_eval( i , ctx , res.rc );
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too

			/*	on FAIL: the lane maps per order — per-byte excess (exact testonly — a merely tall byte prints nothing), the flagged cube bits, the wide lanes; 
				a full-zero accumulator prints always (it is the integral signature, PASS or FAIL)	*/
			for( int d = 1 ; d <= HODIFF_MAX_ORDER ; d++ )
			{
				if( param.hodiff_trials[d] == 0 )
					continue;
				if( !res.rc || res.n_full_zero[d - 1] > 0 )
				{
					trace_fmt( "  order %d:" , d );
					for( int j = 0 ; j < param.samples ; j++ )
						if( ca_binom_upper_tail( res.inactive[d - 1][j] , (uint32_t)param.hodiff_trials[d] , 1.0 / 256.0 ) * (double)param.samples <= CA_ALPHA )
							trace_fmt( " byte%d=%u" , j , res.inactive[d - 1][j] );
					if( res.n_wide[d - 1] > 0 )
						trace_fmt( " WIDE@%d,%d,%d(x%u)" , res.flag_pos[d - 1][0]
							, res.flag_pos[d - 1][1] , res.flag_pos[d - 1][2] , res.n_wide[d - 1] );
					if( res.n_full_zero[d - 1] > 0 )
						trace_fmt( " FULL-ZERO@%d,%d,%d(x%u)" , res.flag_pos[d - 1][0]
							, res.flag_pos[d - 1][1] , res.flag_pos[d - 1][2] , res.n_full_zero[d - 1] );
					trace_fmt( "\n" );
				}
			}

			/*	aggregate the worst case across iterations, per order	*/
			for( int d = 1 ; d <= HODIFF_MAX_ORDER ; d++ )
			{
				if( param.hodiff_trials[d] == 0 )
					continue;
				if( fabs( res.z_pool[d - 1] ) > fabs( results[i].z_pool[d - 1] ) )
					results[i].z_pool[d - 1] = res.z_pool[d - 1];
				if( res.max_byte_z[d - 1] > results[i].max_byte_z[d - 1] )
				{
					results[i].max_byte_z[d - 1] = res.max_byte_z[d - 1];
					results[i].byte_at[d - 1] = res.byte_at[d - 1];
				}
				results[i].n_wide[d - 1] = max( results[i].n_wide[d - 1] , res.n_wide[d - 1] );
				results[i].n_full_zero[d - 1] = max( results[i].n_full_zero[d - 1] , res.n_full_zero[d - 1] );
				if( res.n_wide[d - 1] > 0 || res.n_full_zero[d - 1] > 0 )
					for( int k = 0 ; k < d ; k++ )
						results[i].flag_pos[d - 1][k] = res.flag_pos[d - 1][k];
			}
		}
	}

	//	Log report
	FILE *fd = fopen( CRYPTANALYSIS_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		char tmp2[20] = { 0 };
		fprintf( fd , "------\n %-30.30s %14.14s | %15s | %15s | %15s | %15s | %15s | %-13s\n"
			, "Higher-order" , ca_qty_size( ctx , tmp2 ) , "z pool o1" , "z pool o2" , "z pool o3" , "max byte z" , "wide/full0" , "Status" );
		fprintf( fd , " ----------------------------------------------|-----------------|-----------------|-----------------|-----------------|-----------------|---------------\n" );

		for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
			fprintf( fd , " %45.45s | %15.2f | %15.2f | %15.2f | %15.2f | %9u/%-5u | %-13.13s\n"
				, cipher_names[i]
				, param.hodiff_trials[1] > 0 ? results[i].z_pool[0] : 0.0
				, param.hodiff_trials[2] > 0 ? results[i].z_pool[1] : 0.0
				, param.hodiff_trials[3] > 0 ? results[i].z_pool[2] : 0.0
				, max( results[i].max_byte_z[0] , max( results[i].max_byte_z[1] , results[i].max_byte_z[2] ) )
				, max( results[i].n_wide[0] , max( results[i].n_wide[1] , results[i].n_wide[2] ) )
				, max( results[i].n_full_zero[0] , max( results[i].n_full_zero[1] , results[i].n_full_zero[2] ) )
				, ca_passed( i , ctx ) ? "PASS" : "**FAIL" );
		fclose( fd );
	}
	return ans;
}
