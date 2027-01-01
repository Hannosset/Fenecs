/**
 *  PROJECT Shangri-La Network
 *    @file ca_15_dfa.c
 *   @brief Differential fault analysis (DFA) suite - key-fault differential screen.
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
#include <string.h>

/**
 *  WHAT: for each of diff_bits evenly spread PASSWORD bit positions, runs diff_s trials - a fresh random plaintext is encrypted under the base key,
 *  then re-encrypted under K' = K with ONE bit flipped; the two ciphertexts are compared over the sampled output offsets.
 *  Per trial the baseline ciphertext is ALSO compared against an encryption under a fresh UNRELATED key K_r - the K-control word separating the two mechanisms behind a fault-insensitive byte.
 *  The K_r ciphertext is further scanned against the baseline over EVERY output position up to MAX_SCAN_BYTES - key-independent bytes are localized anywhere,
 *  not only at the sampled offsets; a position that differs once can never be key-independent and drops out of the scan (alive-decay:
 *  each surviving position costs about 256 comparisons in total, not one per trial).
 *  (Plaintext faults are the differential suite's territory, ca_01;
 *  the round-state fault injection classic DFA needs is out of the encrypt-only API's reach - the password is the fault surface this battery has not probed.)
 *
 *	Null: for a fixed plaintext under a random permutation, E_K(P),
 *  E_K'(P) and E_Kr(P) are independent uniform values - each sampled byte is equal with p0 = 1/256 per trial.
 *
 *	SIGNALS (one-sided - the DFA direction is INSENSITIVITY):
 *	  - FAULT-INSENSITIVE: a sampled byte equal in EVERY trial - null
 *  (1/256)^N_trials; the count IS the test. This is the DFA precondition: an output byte that ignores key material.
 *	  - EXCESS-EQUAL: pooled z over all trials x sampled bytes, gate 5.0 (one test per iteration) - partial insensitivity.
 *	  - PER-BYTE: exact upper binomial tail x Bonferroni <= CA_ALPHA (ca_06/ca_08 policy - the z-lattice jumps fixed gates at small budgets); the per-byte z is DISPLAY ONLY.
 *	  - FULL MATCH: C1 == C2 over all sampled bytes in one trial - the whole cipher ignores the fault (dead key material, neighboring- key equivalence). Null 256^{-samples}; any occurrence flags; the fault bit is recorded.
 *	  - WIDE: a trial with >= k simultaneously equal bytes (Poisson,
 *	    budget-calibrated, as in ca_03); any occurrence flags.
 *	  - K-CONTROL (display only, never a verdict): a byte matching under the unrelated key in EVERY trial is fully key-independent. kr > 0 with insens > 0: the byte ignores ALL key material.
 *  insens > 0 with kr = 0: the byte is key-sensitive but the faulted bits never reach it - dead password regions, a reduced effective key space.
 *  The full scan extends the same reading to every output byte (kfree): kfree@0 x1 is a single pre-key output; a regular kfree pattern suggests per-block tags.
 *	Any occurrence is a measurement, never a fault.
 *
 *	WHY: DFA recovers last-round key bytes from a fault's differential;
 *  its precondition is an output byte (or the whole output) that ignores the faulted key material.
 *  This suite measures that precondition - NEIGHBORING-key equivalence.
 *  Orthogonality: ca_08 scores relations between unrelated permutations (random wrong keys), ca_12 scores rotation/slide relations;
 *  here the two permutations differ in exactly ONE key bit - the degeneracy class neither can see.
 *  FENECS note: the configuration is re-derived from the message through the message-dependent KDF, so a key fault rebuilds it entirely;
 *  an insensitive byte means the faulted bit never reaches the configuration (dead schedule material) or the derived configuration ignores it.
 *	Fault positions are spread over the WHOLE password deliberately:
 *  positions outside the effective key material MUST flag - that is the measurement of the reduced effective key space, not a false alarm.
 *
 *  COST: diff_bits x diff_s trials x 3 ca_encode calls per cipher per iteration - base, faulted key, and the fresh unrelated key of the K-control word; the full scan adds comparisons only (alive-decay).
 *
 *  CAVEATS: the classic DFA round-fault injection (state corruption near the end of the computation) is unreachable without decrypt or round-level API access - 
 *		this suite measures the key-fault layer DFA feeds on, not the key-recovery attack itself.
 *		Samples exceeding MAX_DFA_SAMPLES overflow the static buffers, samples > num_bytes folds several offsets onto the same bytes,
 *		and messages past MAX_SCAN_BYTES leave the tail out of the full scan - all are the developer's responsibility (documented _buffer/message bounds, NOT parameter checks: parameters are read exactly as given).
 */

#define MAX_DFA_SAMPLES	1024
#define MAX_SCAN_BYTES	4096	// full-scan cap: baseline + alive map, static

 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;							/* cipher index - the report keys its section by it */
	double z_pool;						/* pooled excess-equal z - the per-iteration gate (5.0) */
	double max_byte_z;					/* worst per-byte excess-equal z - DISPLAY ONLY */
	double mu_byte;						/* null mean per sampled byte */
	double sd_byte;						/* null sd per sampled byte */
	int insens_at;						/* sampled byte equal in EVERY trial, -1 = none */
	int full_at;						/* fault bit of the first full-ciphertext match, -1 = none */
	uint32_t n_insens;					/* insensitive bytes (any occurrence flags) */
	uint32_t n_full;					/* full-ciphertext-match trials (any occurrence flags) */
	uint32_t n_wide;					/* wide trials (any occurrence flags) */
	uint32_t equal[MAX_DFA_SAMPLES];	/* per sampled byte: trials with the byte equal */
	uint32_t wide_cnt[64];				/* wide events per fault position - the word map */
	uint32_t k_equal[MAX_DFA_SAMPLES];	/* K-control: trials where the byte matched under K_r */
	uint32_t n_tail;					/* sampled bytes past the exact binomial tail - verdict */
	int tail_at;						/* first byte past the exact tail, -1 = none */
	uint32_t n_kinsens;					/* fully key-independent bytes (sampled) - display only */
	int k_insens_at;					/* first kr-insensitive byte, -1 = none */
	uint32_t n_kfree;					/* key-independent bytes over the full scan - display only */
	int kfree_at;						/* first key-independent position, -1 = none */
	uint32_t kfree_pos[8];				/* first 8 key-independent positions - the word map */
	bool rc;							/* per-iteration verdict */
};

//	-------------------------------------------------------------------------------------	LOCAL INLINE

/**	One-line experiment description: budget, all gates, both words. */
static inline void trace_header( struct ca_context *const ctx , const struct ca_params param )
{
	char tmp[20] = { 0 };
	format_size( ctx->num_bytes , tmp , sizeof( tmp ) );

	const double p0 = 1.0 / 256.0;
	const double n_tot = (double)param.diff_bits * (double)param.diff_s;
	const double lam_trial = (double)param.samples * p0;
	const int k_wide = wide_threshold( lam_trial , n_tot );

	trace_fmt( ": Data %s, %d key-fault bits x %d trials, equal-byte profile over %d sampled bytes\n"
		, tmp , param.diff_bits , param.diff_s , param.samples );
	trace_fmt( "  - Null: E_K(P), E_K'(P) and E_Kr(P) independent under a random permutation; each sampled\n" );
	trace_fmt( "    byte equal with p = 1/256. One-sided: excess equal - the DFA direction is\n" );
	trace_fmt( "    insensitivity, an output byte that ignores the faulted key material.\n" );
	trace_fmt( "  Fault-insensitive byte (equal in every trial): null (1/256)^%.0f - the\n" , n_tot );
	trace_fmt( "    count IS the test. Full-ciphertext match: 256^-%d - the fault bit is recorded.\n", param.samples );
	trace_fmt( "  Pooled z gate 5.0 over %.0f tests; per-byte verdict: exact upper binomial\n", n_tot * (double)param.samples );
	trace_fmt( "    tail x Bonferroni <= CA_ALPHA; the per-byte z is display only.\n" );
	trace_fmt( "  K-control: a fresh unrelated key per trial separates a key-independent byte (kr > 0)\n" );
	trace_fmt( "    from dead fault regions (kr = 0); the full scan localizes key-independent bytes\n" );
	trace_fmt( "    anywhere in the output (kfree). Display only - never a verdict or a gate.\n" );
	trace_fmt( "  Wide: a trial with >= %d equal bytes flags (Poisson(%.2f) x %.0f <= CA_ALPHA).\n\n", k_wide , lam_trial , n_tot );
}

//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS

/**
 *  One trial = one plaintext, three encryptions: base key, one-bit-faulted key, fresh unrelated key.
 *  Statistics: the equal-byte fault profile, the pooled z, the per-byte exact tail, full matches, wide trials;
 *  the K-control profile and the full scan as display-only diagnostics.
 */
static struct result eval_dfa( struct ca_context *const ctx , const struct ca_params param, const uint64_t pwd[8] , struct result results )
{
	const size_t pwd_bits = sizeof( pwd ) * 8;	// 8 x 64-bit words = 512 password bits
	const double p0 = 1.0 / 256.0;
	const uint32_t n_tot = (uint32_t)param.diff_bits * (uint32_t)param.diff_s;

	const int k_wide = wide_threshold( (double)param.samples * p0 , n_tot );
	const char *const max_iteration = init_progress( param.diff_bits * param.diff_s );
	size_t count = 0;
	uint32_t n_insens = 0;
	uint32_t n_full = 0;
	uint32_t n_wide = 0;
	uint32_t n_alive = 0;
	const size_t scan_len = min( ctx->num_bytes , MAX_SCAN_BYTES );
	int insens_at = -1;
	int full_at = -1;
	uint64_t n_equal_total = 0;
	bool alive[MAX_SCAN_BYTES] = { 0 };			// positions still possibly key-independent

	for( size_t j = 0 ; j < scan_len ; j++ )
		alive[j] = true;
	n_alive = (uint32_t)scan_len;

	for( size_t b = 0 ; b < param.diff_bits ; b++ )
	{
		/**
		 *  spread over the WHOLE password: positions outside the effective key material MUST flag - that is the reduced-key-space measurement,
		 *  not a false alarm (see the FENECS note in the header)
		 */
		const size_t pos = (b * pwd_bits) / param.diff_bits;

		for( int s = 0 ; s < param.diff_s ; s++ )
		{
			ca_processing( ctx , update_progress( ++count , max_iteration ) );

			//	base: fresh plaintext, one encryption under the base key
			ca_gen_input( ctx );
			ca_encode( results.cipher , ctx , pwd );
	
			uint8_t base_all[MAX_SCAN_BYTES] = { 0 };	// baseline ciphertext for the full scan
			memcpy( base_all , ctx->enc_text , scan_len );
	
			uint8_t base[MAX_DFA_SAMPLES] = { 0 };		// baseline ciphertext at the sampled offsets
			memcpy( base , ctx->enc_text , param.samples );

			//	faulted key: one bit of the password flipped, re-encrypt
			uint64_t pwd2[8];
			memcpy( pwd2 , pwd , sizeof( pwd2 ) );
			pwd2[pos / 64] ^= 1ULL << (pos % 64);
			ca_encode( results.cipher , ctx , pwd2 );

			//	difference profile over the sampled offsets only
			int eq = 0;
			for( int j = 0 ; j < param.samples ; j++ )
			{
				const size_t o = (j * ctx->num_bytes) / param.samples;
				if( ctx->enc_text[o] == base[j] )
				{
					results.equal[j]++;
					eq++;
				}
			}
			n_equal_total += (uint64_t)eq;

			/**
			 *  full match: the whole ciphertext ignores the fault - dead key material or neighboring-key equivalence (Biham)
			 */
			if( eq == param.samples && n_full == 0 )
				full_at = (int)pos;
			if( eq == param.samples )
				n_full++;

			/**
			 *  K-control: fresh unrelated key, same plaintext - separates a key-independent byte from a dead fault region (display only)
			 */
			uint64_t kr[8];
			fill_random( (uint8_t *)&kr[0] , sizeof( kr ) );
			ca_encode( results.cipher , ctx , kr );

			for( int j = 0 ; j < param.samples ; j++ )
			{
				const size_t o = (j * ctx->num_bytes) / param.samples;
				if( ctx->enc_text[o] == base[j] )
					results.k_equal[j]++;
			}

			/**
			 *  full scan: the K_r ciphertext against the baseline over every position; a position that differs once drops out for good
			 */
			for( size_t j = 0 ; j < scan_len ; j++ )
			{
				if( !alive[j] )
					continue;
				if( ctx->enc_text[j] != base_all[j] )
				{
					alive[j] = false;
					n_alive--;
				}
			}

			//	wide: one trial whose difference is confined to a few bytes
			if( eq >= k_wide )
			{
				n_wide++;
				if( b < 64 )
					results.wide_cnt[b]++;
			}
		}
	}

	/*	pooled z: excess equal, one-sided, one test per iteration	*/
	const double n_all = (double)n_tot * (double)param.samples;
	const double mu_pool = n_all * p0;
	results.z_pool = ((double)n_equal_total - mu_pool) / sqrt( mu_pool * (1.0 - p0) );

	/**
	 *  per byte: exact upper binomial tail x Bonferroni <= CA_ALPHA - the verdict statistic (ca_06/ca_08 policy); the z is display only
	 */
	results.mu_byte = (double)n_tot * p0;
	results.sd_byte = sqrt( (double)n_tot * p0 * (1.0 - p0) );

	for( int j = 0 ; j < param.samples ; j++ )
	{
		const double z = ((double)results.equal[j] - results.mu_byte) / results.sd_byte;
		if( z > results.max_byte_z )
			results.max_byte_z = z;
		if( results.equal[j] == n_tot )
		{
			if( n_insens == 0 )
				insens_at = j;
			n_insens++;
		}
		if( ca_binom_upper_tail( results.equal[j] , n_tot , p0 ) * (double)param.samples <= CA_ALPHA )
		{
			if( results.n_tail == 0 )
				results.tail_at = j;
			results.n_tail++;
		}
		if( results.k_equal[j] == n_tot )
		{
			if( results.n_kinsens == 0 )
				results.k_insens_at = j;
			results.n_kinsens++;
		}
	}

	/**
	 *  full scan tally: the alive survivors are the key-independent positions; display only - the null per position is (1/256)^N_trials
	 */
	results.n_kfree = n_alive;
	{
		int filled = 0;
		for( size_t j = 0 ; j < scan_len && filled < 8 ; j++ )
			if( alive[j] )
				results.kfree_pos[filled++] = (uint32_t)j;
		results.kfree_at = n_alive > 0 ? (int)results.kfree_pos[0] : -1;
	}

	results.n_insens = n_insens;
	results.insens_at = insens_at;
	results.n_full = n_full;
	results.full_at = full_at;
	results.n_wide = n_wide;
	results.rc = (results.z_pool < 5.0 && results.n_tail == 0
		&& results.n_insens == 0 && results.n_full == 0 && results.n_wide == 0);

	return results;
}

//	-------------------------------------------------------------------------------------	API
/**
 *  One trial = one random plaintext, three encryptions: base key, one-bit-faulted key, fresh unrelated key.
 *  Statistics: the fault profile - insensitive bytes, pooled z, per-byte exact tail, full matches, wide trials;
 *  the K-control profile and the full-scan tally as display-only diagnostics.
 */
bool ca_eval_dfa( struct ca_context *const ctx , const struct ca_params param )
{
	struct result results[] =
	{
		  { 0 , 0.0 , 0.0 , 0.0 , 0.0 , -1 , -1 , 0 , 0 , 0 , { 0 } , { 0 } , { 0 }, 0 , -1 , 0 , -1 , 0 , -1 , { 0 } , false }
		, { 1 , 0.0 , 0.0 , 0.0 , 0.0 , -1 , -1 , 0 , 0 , 0 , { 0 } , { 0 } , { 0 }, 0 , -1 , 0 , -1 , 0 , -1 , { 0 } , false }
		, { 2 , 0.0 , 0.0 , 0.0 , 0.0 , -1 , -1 , 0 , 0 , 0 , { 0 } , { 0 } , { 0 }, 0 , -1 , 0 , -1 , 0 , -1 , { 0 } , false }
	};
	bool ans = true;
	trace_header( ctx , param );

	uint16_t count = 0;
	while( ctx->keepon && count < ctx->num_tests * 40 )
	{
		uint64_t pwd[8];
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );	// fresh key material per iteration

		for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			//	fresh result per iteration - no stale maxima (house rule)
			struct result result = { i , 0.0 , 0.0 , 0.0 , 0.0 , -1 , -1 , 0 , 0 , 0, { 0 } , { 0 } , { 0 } , 0 , -1 , 0 , -1 , 0 , -1 , { 0 } , false };
			const struct result res = eval_dfa( ctx , param , pwd , result );

			trace_fmt( " %s: zPool=%.2f, maxByteZ=%.2f, insens=%u, full=%u, wide=%u, tail=%u, kr=%u, kfree=%u" 
				, cipher_names[i] , res.z_pool , res.max_byte_z, res.n_insens , res.n_full , res.n_wide , res.n_tail , res.n_kinsens, res.n_kfree );

			count += 1;
			ca_end_eval( i , ctx , res.rc );
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too

			/**
			 *  on FAIL: exact-tail bytes, the insensitive byte, the kr-insensitive byte, the full-match fault bit, wide fault positions
			 */
			if( !res.rc )
			{
				trace_fmt( "  word map:" );
				for( int j = 0 ; j < param.samples ; j++ )
					if( ca_binom_upper_tail( res.equal[j] , (uint32_t)((double)param.diff_bits* (double)param.diff_s) , 1.0 / 256.0 ) * (double)param.samples <= CA_ALPHA )
						trace_fmt( " byte%d=%u" , j , res.equal[j] );
				if( res.n_insens > 0 )
					trace_fmt( " insens@%d x%u" , res.insens_at , res.n_insens );
				if( res.n_kinsens > 0 )
					trace_fmt( " kr-insens@%d x%u" , res.k_insens_at , res.n_kinsens );
				if( res.n_kfree > 0 )
				{
					trace_fmt( " kfree@%d x%u:" , res.kfree_at , res.n_kfree );
					for( int k = 0 ; k < 8 && k < (int)res.n_kfree ; k++ )
						trace_fmt( " %u" , res.kfree_pos[k] );
				}
				if( res.n_full > 0 )
					trace_fmt( " full@%d x%u" , res.full_at , res.n_full );
				for( size_t b = 0 ; b < param.diff_bits && b < 64 ; b++ )
					if( res.wide_cnt[b] > 0 )
						trace_fmt( " b%d:%u wide" , (int)b , res.wide_cnt[b] );
				trace_fmt( "\n" );
			}

			/**
			 *  aggregate: event counters sum ALWAYS (the count is the test); the z values are one-sided excess statistics - plain max is correct;
			 *  localization comes from the failing iteration only (ca_01 pattern)
			 */
			results[i].n_insens += res.n_insens;
			results[i].n_full += res.n_full;
			results[i].n_wide += res.n_wide;
			results[i].n_tail += res.n_tail;
			results[i].n_kinsens += res.n_kinsens;
			results[i].n_kfree += res.n_kfree;
			if( res.z_pool > results[i].z_pool )
				results[i].z_pool = res.z_pool;
			if( res.max_byte_z > results[i].max_byte_z )
				results[i].max_byte_z = res.max_byte_z;
			if( !res.rc )
			{
				results[i].insens_at = res.insens_at;
				results[i].full_at = res.full_at;
				results[i].tail_at = res.tail_at;
				results[i].k_insens_at = res.k_insens_at;
				results[i].kfree_at = res.kfree_at;
			}
		}
	}

	FILE *fd = fopen( CRYPTANALYSIS_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		char tmp2[20] = { 0 };

		fprintf( fd , "------\n %-30.30s %14.14s | %15s | %15s | %12s | %12s | %12s | %12s | %12s | %12s | %12s | %12s | %-13s\n"
			, ctx->label , ca_qty_size( ctx , tmp2 ) , "z pool" , "max byte z" , "insens" , "full" , "wide"
			, "tail" , "kr" , "kfree" , "insens @" , "kfree @" , "Status" 
		);
		fprintf( fd , " ----------------------------------------------|-%15s-|-%15s-|-%12s-|-%12s-|-%12s-|-%12s-|-%12s-|-%12s-|-%12s-|-%12s-|-%11s\n"
			, "---------------" , "---------------" , "------------" , "------------" , "------------"
			, "------------" , "------------" , "------------" , "------------" , "------------" , "-----------" 
		);

		for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
			fprintf( fd , " %45s | %15.2f | %15.2f | %12u | %12u | %12u | %12u | %12u | %12u | %12d | %12d | %s\n"
				, cipher_names[i] , results[i].z_pool , results[i].max_byte_z, results[i].n_insens , results[i].n_full , results[i].n_wide
				, results[i].n_tail , results[i].n_kinsens , results[i].n_kfree, results[i].insens_at , results[i].kfree_at
				, ca_passed( i , ctx ) ? "PASS" : "**FAIL" );
		fclose( fd );
	}
	return ans;
}
