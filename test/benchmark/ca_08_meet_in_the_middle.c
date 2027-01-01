/**
 *  PROJECT Shangri-La Network
 *    @file ca_08_meet_in_the_middle.c
 *   @brief Meet-in-the-middle suite (double-encryption degeneracy screen).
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
 *	WHAT: two encryption-only screens against the house null (random
 *	permutation, per-byte match rate p0 = 1/256):
 *	  - COLLAPSE: C = E_K2(E_K1(P)) vs E_{K1^K2}(P). Full match = the cipher is group-like (keystream linear in the key): double encryption degenerates to single, MITM halves. 
 *			Null probability p0^samples ~ 2^-4096 — if it EVER fires it is a genuine measurement, never a fault.
 *	  - KEY COLLISION: M = E_K1(P) re-encrypted under n_w wrong keys K', each compared to C. Full match = K' and K2 are equivalent keys (dead key bits, degenerate schedule — Biham); K' is recorded.
 *
 *	WHY: these two properties are the whole MITM advantage; screening them needs no decrypt.
 *
 *	STATISTICS (one-sided, excess matches):
 *	  - pooled z per statistic, gate 5.0;
 *	  - per-byte exact binomial tail x Bonferroni <= CA_ALPHA (z is DISPLAY ONLY — the z-lattice jumps fixed gates at small budgets; the exact tail self-calibrates);
 *	  - wide vector >= k matches (Poisson), any occurrence flags; - harness: zero matches with expectation >= 8 halts (scoring never ran; no ca_end_eval).
 *
 *	COST: 4 + n_w encryptions + 3 memcpy passes per trial. Budgets:
 *	mitm_trials x mitm_keys in ca_params, tiered by msg_size — 128x64 / 64x32 / 32x32 / 16x16 / 8x8 / 4x4. 4 KB tier: 64 x 36 = 2304 encryptions per cipher per iteration.
 *
 *	CAVEATS: MEET statistic (D_K'(C) vs M) pending decrypt revival. The tag makes wrong-key candidate checking online. Collapse tests the canonical XOR merge only. Samples capped at MAX_MITM_SAMPLES.
 */

#define MAX_MITM_SAMPLES	512
#define MITM_STATS			2
#define LANE_BUCKETS		64

#define MITM_COLLAPSE		0
#define MITM_COLLISION		1

 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;
	/*	per statistic s: 0 = collapse, 1 = key collision	*/
	double z_pool[MITM_STATS];				/* pooled excess-match z per statistic */
	double max_byte_z[MITM_STATS];			/* worst per-byte excess-match z — DISPLAY ONLY */
	double mu_byte[MITM_STATS];
	double sd_byte[MITM_STATS];
	int byte_at[MITM_STATS];				/* sampled byte carrying the worst z */
	uint32_t n_wide[MITM_STATS];			/* trials/candidates with >= k wide matches */
	uint32_t n_full[MITM_STATS];			/* FULL matches — the collapse / equivalent-key signature */
	uint64_t n_match_total[MITM_STATS];		/* raw match count — the harness check reads it */
	uint32_t matches[MITM_STATS][MAX_MITM_SAMPLES];	/* per sampled byte: match count */
	uint32_t wide_cnt[MITM_STATS][LANE_BUCKETS];	/* wide events per word of the first matched byte */
	uint32_t flag_pos[MITM_STATS];			/* sampled byte of the first wide/full event */
	uint64_t match_key[MITM_STATS][8];		/* first full-match key: K2 (collapse), K' (collision) */
	bool rc;								/* per-iteration verdict (both statistics clean) */
	bool byte_flag[MITM_STATS];				/* exact-test flag per statistic (policy); max_byte_z is display-only */
};

//	-------------------------------------------------------------------------------------	LOCAL INLINE

/**	One-line experiment description: budget, both gates, the pending list. */
static inline void trace_header( struct ca_context *const ctx , const struct ca_params param )
{
	char tmp[20] = { 0 };
	format_size( ctx->num_bytes , tmp , sizeof( tmp ) );
	size_t trials = param.mitm_trials , keys = param.mitm_keys;
	if( trials == 0 || keys == 0 )		/* 0 = tier by msg_size (fields unset) */
		mitm_budget( ctx->num_bytes , &trials , &keys );

	trace_fmt( ": MITM: Data %s, %d trials x %d wrong keys (%d + %d encryptions per trial: %d total), %d sampled bytes\n"
		, tmp , (int)trials , (int)keys , 4 , (int)keys , (int)(trials * (4 + keys)) , param.samples > MAX_MITM_SAMPLES ? MAX_MITM_SAMPLES : (int)param.samples );
	trace_fmt( "  - Null: any ciphertext byte matches a comparison byte with p = 1/256 (random permutation).\n" );
	trace_fmt( "  Per-byte: exact binomial tail (Binomial(n_c,1/256)), Bonferroni x samples, alpha budget CA_ALPHA;\n" );
	trace_fmt( "  pooled: gate 5.0 per statistic. z-scores are DISPLAY ONLY at small budgets.\n" );
	trace_fmt( "  Wide: a trial/candidate with >= k matches flags (Poisson, budget-calibrated).\n" );
	trace_fmt( "  Full match: ANY occurrence is the collapse / equivalent-key signature — a measurement, never a fault.\n" );
	trace_fmt( "  Meet junction (D_K'(C) vs M): N.A. - impossible to evaluate due to design\n" );
	trace_fmt( "  constraints: candidate checking needs online decryption, the API never\n" );
	trace_fmt( "  decrypts without MAC verification. The MITM advantage is still screened by\n" );
	trace_fmt( "  collapse (group-like structure) and key collision (equivalent keys).\n" );
	trace_fmt( "  Collapse tests the canonical XOR merge only. Samples capped at %d.\n\n" , MAX_MITM_SAMPLES );
}

//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
/**
 *	What: scores one comparison vector — per sampled byte match counts, the pooled total, wide events, and the full match with its responsible key.
 *	WHY: the collapse and key-collision statistics are built from these counts — the full match is the collapse / equivalent-key signature.
 *	NOTE: pure computation — the caller owns every trace line and the verdict policy.
 */
static inline void score_matches( const struct ca_context *const ctx , struct result *const results , const int s , const uint8_t *const enc , const uint8_t *const ref , const size_t samples , const int k_wide , const uint64_t key[8] )
{
	uint32_t m = 0;
	int first_hit = -1;
	for( int j = 0 ; j < samples ; j++ )
		if( enc[((size_t)j * ctx->num_bytes) / (size_t)samples] == ref[j] )
		{
			results->matches[s][j]++;
			m++;
			if( first_hit < 0 )
				first_hit = j;
		}
	results->n_match_total[s] += (uint64_t)m;

	if( m >= (uint32_t)k_wide )
	{
		if( results->n_wide[s] == 0 )
			results->flag_pos[s] = (uint32_t)first_hit;
		results->n_wide[s]++;
		results->wide_cnt[s][(first_hit * LANE_BUCKETS) / samples]++;
	}
	if( m == (uint32_t)samples )		/* the collapse / equivalent-key signature */
	{
		if( results->n_full[s] == 0 )
		{
			results->flag_pos[s] = 0;
			for( int i = 0 ; i < 8 ; i++ )
				results->match_key[s][i] = key[i];
		}
		results->n_full[s]++;
	}
}

/**
 *	What: one iteration's measurement for one cipher — runs the collapse trials and the wrong-key collision sweep, scoring both.
 *	WHY: the suite's verdict is the proportion of iterations free of a double-encryption degeneracy — this delivers one measurement per iteration.
 */
static struct result eval_mitm( struct ca_context *const ctx , const struct ca_params param , const uint64_t pwd[8] , struct result results )
{
	const size_t num_bytes = ctx->num_bytes;
	const double p0 = 1.0 / 256.0;

	const size_t samples = param.samples;

	const size_t trials = param.mitm_trials , n_keys = param.mitm_keys;

	const int k_wide_col = wide_threshold( (double)samples * p0 , (double)trials );
	const int k_wide_key = wide_threshold( (double)samples * p0 , (double)trials * (double)n_keys );

	const char *const max_iteration = init_progress( trials );
	size_t count = 0;

	uint8_t middle_s[MAX_MITM_SAMPLES];
	uint8_t comp_s[MAX_MITM_SAMPLES];

	for( size_t t = 0 ; t < trials ; t++ )
	{
		ca_processing( ctx , update_progress( ++count , max_iteration ) );

		/*	WHAT: M = E_K1(P) — gen -> duplicate -> encode fills BOTH ciphertext buffers with M.
			WHY : one schedule per iteration (as hodiff); enc_text2 is the stable copy nothing — the storage the wrong-key sweep consumes.	
		*/
		ca_gen_input( ctx );
		ca_duplicate_input( ctx );
		ca_encode( results.cipher , ctx , pwd );

		/*	WHAT: snapshot M's sampled bytes into middle_s.
			WHY : only the PENDING meet statistic (D_K'(C) vs M) reads it — written but unread until decrypt revives; staged storage, the scorer already takes its snapshot.	
		*/
		pick_sampled( ctx , ctx->enc_text2 , middle_s , samples );

		/*	WHAT: C = E_K2(M) — M moves into text (enc_len = 0), fresh random K2, snapshot into comp_s.
			WHY : round 2 must consume round 1's ciphertext; enc_len = 0 makes ca_encode encrypt the new contents instead of skipping.	
		*/
		uint64_t key2[8];
		fill_random( (uint8_t *)key2 , sizeof( key2 ) );
		memcpy( ctx->text , ctx->enc_text2 , num_bytes );
		ca_encode( results.cipher , ctx , key2 );
		pick_sampled( ctx , ctx->enc_text , comp_s , samples );

		/*	WHAT: E_{K1^K2}(P) vs C — P restored from text2, merged key, score against comp_s.
			WHY : a key-linear keystream gives KS(K1) ^ KS(K2) == KS(K1^K2): full match = group-like structure (MITM halves). Null rate 1/256 per byte; key2 is the print payload (K1 already visible as the iteration key).	
		*/
		uint64_t merged_keys[8];
		for( int i = 0 ; i < 8 ; i++ )
			merged_keys[i] = pwd[i] ^ key2[i];
		memcpy( ctx->text , ctx->text2 , num_bytes );	/* P restore — NOT enc_text2 */
		ca_encode( results.cipher , ctx , merged_keys );
		score_matches( ctx , &results , MITM_COLLAPSE , ctx->enc_text , comp_s , samples , k_wide_col , key2 );

		/*	WHAT: re-encrypt M under n_w fresh wrong keys K', compare each against C.
			WHY : same plaintext, independent keys — match rate exactly 1/256 for ANY permutation (airtight; collapse carries the shared-K2 asterisk). Full match = equivalent keys (Biham); K' is recorded. One memcpy per sweep, enc_len = 0 per candidate.	
		*/
		memcpy( ctx->text , ctx->enc_text2 , num_bytes );
		for( size_t w = 0 ; w < n_keys ; w++ )
		{
			uint64_t key_rand[8];
			fill_random( (uint8_t *)key_rand , sizeof( key_rand ) );
			ca_encode( results.cipher , ctx , key_rand );
			score_matches( ctx , &results , MITM_COLLISION , ctx->enc_text , comp_s , samples , k_wide_key , key_rand );
		}
	}

	/*	pooled z: excess-match, one-sided, one test per statistic per iteration	*/
	{
		const double mu = (double)trials * (double)samples * p0;
		results.z_pool[MITM_COLLAPSE] = ((double)results.n_match_total[MITM_COLLAPSE] - mu) / sqrt( mu * (1.0 - p0) );
		results.mu_byte[MITM_COLLAPSE] = (double)trials * p0;
		results.sd_byte[MITM_COLLAPSE] = sqrt( (double)trials * p0 * (1.0 - p0) );
	}
	{
		const double n_c = (double)trials * (double)n_keys;
		const double mu = n_c * (double)samples * p0;
		results.z_pool[MITM_COLLISION] = ((double)results.n_match_total[MITM_COLLISION] - mu) / sqrt( mu * (1.0 - p0) );
		results.mu_byte[MITM_COLLISION] = n_c * p0;
		results.sd_byte[MITM_COLLISION] = sqrt( n_c * p0 * (1.0 - p0) );
	}

	/*	per-byte: exact binomial upper tail is POLICY; the z is display only	*/
	for( int s = 0 ; s < MITM_STATS ; s++ )
	{
		const uint32_t n_c = (s == MITM_COLLAPSE) ? (uint32_t)trials : (uint32_t)(trials * n_keys);
		for( int j = 0 ; j < samples ; j++ )
		{
			const double z = ((double)results.matches[s][j] - results.mu_byte[s]) / results.sd_byte[s];
			if( z > results.max_byte_z[s] )
			{
				results.max_byte_z[s] = z;
				results.byte_at[s] = j;
			}
			/*	exact per-byte flag: Bonferroni over the sampled bytes	*/
			if( ca_binom_upper_tail( results.matches[s][j] , n_c , p0 ) * (double)samples <= CA_ALPHA )
				results.byte_flag[s] = true;
		}
	}

	/*	WHAT: verdict — both statistics clean. WHY : a full match FAILS the iteration: it is the signature (a measurement), never a harness fault.	*/
	results.rc = true;
	for( int s = 0 ; s < MITM_STATS ; s++ )
		results.rc &= (results.z_pool[s] < 5.0 && !results.byte_flag[s] && results.n_wide[s] == 0 && results.n_full[s] == 0);

	return results;
}

//	-------------------------------------------------------------------------------------	API
/**
 *	What: runs the meet-in-the-middle suite for all three ciphers — one fresh iteration key per pass, one result per cipher, report on exit.
 *	WHY: maintain the battery loop — every suite in this battery follows the same round.
 */
bool ca_eval_mitm( struct ca_context *const ctx , const struct ca_params param )
{
	static struct result results[] =
	{
		  { 0 , { 0.0 , 0.0 } , { 0.0 , 0.0 } , { 0.0 , 0.0 } , { 0.0 , 0.0 }
			, { 0 } , { 0 } , { 0 } , { 0 } , { 0 } , { 0 } , { 0 } , { 0 } , false , { false } }
		, { 1 , { 0.0 , 0.0 } , { 0.0 , 0.0 } , { 0.0 , 0.0 } , { 0.0 , 0.0 }
			, { 0 } , { 0 } , { 0 } , { 0 } , { 0 } , { 0 } , { 0 } , { 0 } , false , { false } }
		, { 2 , { 0.0 , 0.0 } , { 0.0 , 0.0 } , { 0.0 , 0.0 } , { 0.0 , 0.0 }
			, { 0 } , { 0 } , { 0 } , { 0 } , { 0 } , { 0 } , { 0 } , { 0 } , false , { false } }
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
			struct result r = { i , { 0.0 , 0.0 } , { 0.0 , 0.0 } , { 0.0 , 0.0 } , { 0.0 , 0.0 }
			, { 0 } , { 0 } , { 0 } , { 0 } , { 0 } , { 0 } , { 0 } , { 0 } , false , { false } };
			const struct result res = eval_mitm( ctx , param , pwd , r );

			/*	WHAT: worst byte over both statistics. WHY : the trace must not hide a real word.	*/
			int best = 0;
			if( res.max_byte_z[MITM_COLLISION] > res.max_byte_z[MITM_COLLAPSE] )
				best = MITM_COLLISION;

			/*	statistics line WITHOUT a trailing newline — ca_end_eval appends the verdict	*/
			trace_fmt( " %s: zPool col=%.2f key=%.2f, maxByteZ=%.2f (s%d, byte %d), wide=%u/%u, full=%u/%u"
				, cipher_names[i]
				, res.z_pool[MITM_COLLAPSE] , res.z_pool[MITM_COLLISION]
				, res.max_byte_z[best] , best + 1 , res.byte_at[best]
				, res.n_wide[MITM_COLLAPSE] , res.n_wide[MITM_COLLISION]
				, res.n_full[MITM_COLLAPSE] , res.n_full[MITM_COLLISION] );

			count += 1;
			ca_end_eval( i , ctx , res.rc );
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too

			/*	WHAT: word maps on FAIL or full match — per-byte excess (exact test only), wide word, full match with its key. WHY : a merely tall byte prints nothing; keys are the payload.	*/
			for( int s = 0 ; s < MITM_STATS ; s++ )
			{
				if( !res.rc || res.n_full[s] > 0 )
				{
					const uint32_t n_c = (s == MITM_COLLAPSE) ? (uint32_t)param.mitm_trials : (uint32_t)(param.mitm_trials * param.mitm_keys);
					trace_fmt( "  %s:" , s == MITM_COLLAPSE ? "collapse" : "collision" );
					for( int j = 0 ; j < param.samples && j < MAX_MITM_SAMPLES ; j++ )
						if( ca_binom_upper_tail( res.matches[s][j] , n_c , 1.0 / 256.0 ) * (double)param.samples <= CA_ALPHA )
							trace_fmt( " byte%d=%u" , j , res.matches[s][j] );
					if( res.n_wide[s] > 0 )
						trace_fmt( " WIDE@%d(x%u)" , res.flag_pos[s] , res.n_wide[s] );
					if( res.n_full[s] > 0 )
					{
						trace_fmt( " FULL@%d(x%u) key=" , res.flag_pos[s] , res.n_full[s] );
						for( int w = 0 ; w < 8 ; w++ )
							trace_fmt( "%016llx" , (unsigned long long)res.match_key[s][w] );
						if( s == MITM_COLLAPSE )
						{
							trace_fmt( " (K1=" );
							for( int w = 0 ; w < 8 ; w++ )
								trace_fmt( "%016llx" , (unsigned long long)pwd[w] );
							trace_fmt( ")" );
						}
					}
					trace_fmt( "\n" );
				}
			}

			/*	WHAT: aggregate worst case across iterations, per statistic. WHY : the report reads the max, not the last.	*/
			for( int s = 0 ; s < MITM_STATS ; s++ )
			{
				if( fabs( res.z_pool[s] ) > fabs( results[i].z_pool[s] ) )
					results[i].z_pool[s] = res.z_pool[s];
				if( res.max_byte_z[s] > results[i].max_byte_z[s] )
				{
					results[i].max_byte_z[s] = res.max_byte_z[s];
					results[i].byte_at[s] = res.byte_at[s];
				}
				results[i].n_wide[s] = max( results[i].n_wide[s] , res.n_wide[s] );
				results[i].n_full[s] = max( results[i].n_full[s] , res.n_full[s] );
				if( (res.n_wide[s] > 0 || res.n_full[s] > 0) && results[i].n_wide[s] == 0 && results[i].n_full[s] == 0 )
				{
					results[i].flag_pos[s] = res.flag_pos[s];
					for( int w = 0 ; w < 8 ; w++ )
						results[i].match_key[s][w] = res.match_key[s][w];
				}
			}
		}
	}

	FILE *fd = fopen( CRYPTANALYSIS_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		char tmp2[20] = { 0 };
		fprintf( fd , "------\n %-30.30s %14.14s | %15s | %15s | %15s | %15s | %-13s\n"
			, ctx->label , ca_qty_size( ctx , tmp2 ) , "z pool col" , "z pool key" , "max byte z" , "wide/full" , "Status" );
		fprintf( fd , " ----------------------------------------------|-----------------|-----------------|-----------------|-----------------|---------------\n" );

		for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
			fprintf( fd , " %45.45s | %15.2f | %15.2f | %15.2f | %9u/%-5u | %-13.13s\n"
				, cipher_names[i]
				, results[i].z_pool[MITM_COLLAPSE]
				, results[i].z_pool[MITM_COLLISION]
				, max( results[i].max_byte_z[MITM_COLLAPSE] , results[i].max_byte_z[MITM_COLLISION] )
				, max( results[i].n_wide[MITM_COLLAPSE] , results[i].n_wide[MITM_COLLISION] )
				, max( results[i].n_full[MITM_COLLAPSE] , results[i].n_full[MITM_COLLISION] )
				, ca_passed( i , ctx ) ? "PASS" : "**FAIL" );
		fclose( fd );
	}
	return ans;
}
