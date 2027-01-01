/**
 *  PROJECT Shangri-La Network
 *    @file ca_17_dpa.c
 *   @brief Differential / correlation power analysis (DPA/CPA) suite - the hypothesis-driven timing screen.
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
 *  WHAT: param.samples trials per cipher per iteration under ONE fixed iteration key (the DPA setting: fixed key, many plaintexts).
 *  Each trial draws a fresh random plaintext, records its bytes at DPA_POS spread positions, and times the encryption best-of-DPA_REPS (the minimum filters OS jitter);
 *  the same plaintext is then re-encrypted under one fresh UNRELATED control key and timed the same way - the CONTROL word.
 *  The hypothesis sweep then correlates, for every plaintext position and every hypothesized subkey byte value, the Hamming-weight selector HW(plaintext byte XOR hypothesis) against both timing words.
 *  The clock lives in the platform layer (now_seconds, platform_abstraction.c).
 *
 *  Null: under a random permutation the timing is independent of the plaintext and of the key - every hypothesis correlation is null;
 *  the max |z| over DPA_N_TESTS hypotheses is ~4.3 in the null, and the exact two-sided normal tail x Bonferroni keeps the per-iteration flag rate at CA_ALPHA.
 *  An occasional flag is absorbed by the proportion verdict (the ca_end_eval policy), never treated as an abort.
 *
 *	SIGNALS (two-sided - a timing oracle is exploitable in either direction, as in ca_16):
 *	  - CPA: a hypothesis whose correlation passes the exact tail x Bonferroni gate flags; the argmax (position, value) winner is recorded. hyp @ is packed (position << 8) | value.
 *	  - CONTROL: the same hypotheses against the control-key timings. A base spike absent in control is a KEY-DEPENDENT candidate - the DPA direction.
 *  A spike replicating in both words is message-intrinsic structure (the ca_16 KDF layout class) - a real measurement, but not key leakage; the word map labels it msg=1.
 *  Both flag the iteration; the word map separates the readings.
 *	  - PERSISTENCE: the base winner feeds a per-cipher histogram (rep); a hypothesis winning repeatedly across iterations is the strongest claim this screen can make. Any occurrence is a measurement, never a fault.
 *
 *  WHY: DPA/CPA recover key bytes from a power side channel by testing key hypotheses against a power model; 
 *		neither ca_01 (value differentials, no hypothesis structure) nor ca_16 (timing, no hypothesis structure) can localize a leak to a stage and a byte value.
 *  This suite is the intersection - the hypothesis-driven timing screen - and its winner names the leaking position and subkey value, which is the first localization the battery can produce for a timing side channel.
 *
 *  COST: DPA_WARMUP warm-up encodes, then samples x 2 keys x DPA_REPS encodes per cipher per iteration; the sweep adds ~1M table lookups and no encodes.
 *
 *  CAVEATS: one timing scalar per encryption - a first-order screen against a coarse proxy, not oscilloscope-grade CPA with thousands of trace points;
 *  single-bit leaks and masked stages sit below its sensitivity (detection needs correlation ~0.20 at 512 trials, a full HW 0..8 timing swing of ~1.2 sigma).
 *  Heavy tails (the FENECS slow class) can distort Pearson - best-of-reps filters jitter and the control word separates message-intrinsic from key-dependent;
 *  a key-dependent spike must reproduce across iterations before it is believed.
 *  The selector model assumes a byte-linear mixing stage (subkey XOR data); the full 256-value sweep covers any first-order byte-linear stage, non-byte-linear stages are not.
 *  Trials beyond MAX_DPA_SAMPLES overflow the static buffers, samples <= 2 breaks the statistics - the developer's responsibility (documented bounds, NOT parameter checks: parameters are read exactly as given).
 */

#define MAX_DPA_SAMPLES	5000	// trials _buffer bound - matches the tier-1 hamming budget
#define DPA_POS			8		// plaintext positions probed per iteration
#define DPA_HYPS		256		// subkey hypotheses per position - the full byte sweep
#define DPA_REPS		8		// best-of reps per timed point - the OS-jitter filter
#define DPA_WARMUP		8		// warm-up encodes before the first trial
#define DPA_CIPHERS		3		// the battery's cipher count - the persistence histogram words
#define DPA_N_TESTS		(DPA_POS * DPA_HYPS)	// 2048 hypotheses per word - the Bonferroni factor

 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;					/* cipher index - the report keys its section by it */
	double max_z;				/* worst base-word hypothesis |z| - the verdict statistic */
	int hyp_at;					/* base winner, packed (position << 8) | value, -1 = none */
	double ctrl_z;				/* worst control-word hypothesis |z| - display only */
	int ctrl_at;				/* control winner, packed, -1 = none */
	bool msg_like;				/* the base winner also spikes in control - message-intrinsic */
	uint32_t n_flag;			/* base hypotheses past the exact-Bonferroni gate this iteration */
	uint32_t rep;				/* iterations the base winner has won so far - persistence */
	double mu_time;				/* mean best-of-reps base time - the noise floor */
	double sd_time;				/* sd of the same - the noise floor scale */
	bool rc;					/* per-iteration verdict */
};

//	-------------------------------------------------------------------------------------	LOCAL INLINE

/**	One-line experiment description: budget, both words, the hypothesis space, the gates. */
static inline void trace_header( struct ca_context *const ctx , const struct ca_params param )
{
	char tmp[20] = { 0 };
	format_size( ctx->num_bytes , tmp , sizeof( tmp ) );

	trace_fmt( ": Data %s, %d trials x 1 fixed key + 1 control key x %d reps, best-of-reps wall clock\n" , tmp , param.samples , DPA_REPS );
	trace_fmt( "  - Null: under a random permutation the timing is independent of the plaintext and of the key\n" );
	trace_fmt( "    - every hypothesis correlation is null; the max |z| over %d hypotheses is ~4.3 in the null\n" , DPA_N_TESTS );
	trace_fmt( "    and the exact two-sided tail x Bonferroni keeps the per-iteration flag rate at CA_ALPHA.\n" );
	trace_fmt( "  CPA: for each of %d positions and each of %d hypothesized subkey bytes, the selector is the Hamming\n" , DPA_POS , DPA_HYPS );
	trace_fmt( "    weight of (plaintext byte XOR hypothesis) - the power model of a byte-linear key-mixing stage;\n" );
	trace_fmt( "    the full 256-value sweep covers every possible effective subkey byte - no cipher internals needed.\n" );
	trace_fmt( "  CONTROL: the same %d hypotheses against the control-key timings - same selectors, different key. A\n" , DPA_N_TESTS );
	trace_fmt( "    base spike absent in control is a KEY-DEPENDENT candidate; a spike in both words is message-\n" );
	trace_fmt( "    intrinsic structure (the ca_16 KDF layout class). Both flag; the word map separates the readings.\n" );
	trace_fmt( "  PERSISTENCE: the base winner feeds a per-cipher histogram; a hypothesis winning repeatedly is the\n" );
	trace_fmt( "    strongest claim. COST: %d warm-up + %d x 2 x %d encodes per cipher per iteration + the sweep.\n\n" , DPA_WARMUP , param.samples , DPA_REPS );
}

//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS

/**
 *  One trial = one fresh plaintext timed under the base key and under the control key.
 *  The sweep then correlates the Hamming-weight selectors against both timing words: the worst base |z| with its (position, value) winner, the control twin, the exact-Bonferroni flag count, the noise floor.
 *  The words share the plaintext, so a message-intrinsic spike replicates and a key-dependent one does not.
 */
static struct result eval_dpa( struct ca_context *const ctx , const struct ca_params param , const uint64_t pwd[8] , struct result results )
{
	const size_t trials = param.hamming;	// the correlation budget - the hamming field's stated purpose
	const char *const max_iteration = init_progress( (size_t)trials );
	size_t count = 0;
	uint64_t kr[8];
	int pos = 0;
	int v = 0;
	int j = 0;
	int r = 0;
	int n_flag = 0;
	int hyp_at = -1;
	int ctrl_at = -1;
	bool msg_like = false;
	double max_zb = 0.0;
	double max_zc = 0.0;
	double sum_tb = 0.0;
	double sum_tb2 = 0.0;
	double sum_tc = 0.0;
	double sum_tc2 = 0.0;
	uint8_t hw_tab[256];
	static uint8_t pb[DPA_POS][MAX_DPA_SAMPLES];	// static: 8 x 5000 B no longer stack-safe
	static double tb[MAX_DPA_SAMPLES];	// base word timings - fully written before any read, no memset
	static double tc[MAX_DPA_SAMPLES];	// control word timings - same

	//	Hamming-weight table: the power model's selector values, rebuilt per call (256 ops)
	for( v = 0 ; v < DPA_HYPS ; v++ )
	{
		uint8_t x = (uint8_t)v;
		uint8_t c = 0;
		while( x != 0 )
		{
			c = (uint8_t)(c + (x & 1));
			x >>= 1;
		}
		hw_tab[v] = c;
	}

	//	warm-up: the first encodes pay cache and branch misses - never part of a measurement
	for( r = 0 ; r < DPA_WARMUP ; r++ )
	{
		ca_gen_input( ctx );
		ca_encode( results.cipher , ctx , pwd );
	}

	for( j = 0 ; j < trials ; j++ )
	{
		ca_processing( ctx , update_progress( ++count , max_iteration ) );

		//	fresh plaintext - the same bytes feed the base word, the control word and every hypothesis
		ca_gen_input( ctx );
		for( pos = 0 ; pos < DPA_POS ; pos++ )
			pb[pos][j] = ctx->text[(pos * ctx->num_bytes) / DPA_POS];

		//	base key: best-of-reps timing; enc_len is cleared before EVERY encode
		double t_base = 0.0;
		for( r = 0 ; r < DPA_REPS ; r++ )
		{
			struct platform_timer timer;
			platform_timer_init( &timer );
			ca_encode( results.cipher , ctx , pwd );
			const double t1 = platform_timer_elapsed_msecs( &timer ) / 1000.0;
			if( r == 0 || t1  < t_base )
				t_base = t1 ;
		}
		tb[j] = t_base;

		//	one control key per iteration, same plaintext, same procedure - the paired control word
		fill_random( (uint8_t *)&kr[0] , sizeof( kr ) );
		double t_rand = 0.0;
		for( r = 0 ; r < DPA_REPS ; r++ )
		{
			struct platform_timer timer;
			platform_timer_init( &timer );
			ca_encode( results.cipher , ctx , kr );
			const double t1 = platform_timer_elapsed_msecs( &timer ) / 1000.0;
			if( r == 0 || t1 < t_rand )
				t_rand = t1;
		}
		tc[j] = t_rand;
	}

	//	word moments once: the timing variances are fixed denominators across all 2048 hypotheses
	for( j = 0 ; j < trials ; j++ )
	{
		sum_tb += tb[j];
		sum_tb2 += tb[j] * tb[j];
		sum_tc += tc[j];
		sum_tc2 += tc[j] * tc[j];
	}
	const double n_d = (double)trials;
	const double var_tb = (sum_tb2 - sum_tb * sum_tb / n_d) / (n_d - 1.0);
	const double var_tc = (sum_tc2 - sum_tc * sum_tc / n_d) / (n_d - 1.0);

	/**
	 *  the hypothesis sweep: positions x 256 subkey values, Pearson against both words;
	 *  the exact two-sided normal tail x Bonferroni (2048 tests) is the verdict gate, the z is also the display
	 */
	for( pos = 0 ; pos < DPA_POS ; pos++ )
		for( v = 0 ; v < DPA_HYPS ; v++ )
		{
			double sx = 0.0;
			double sxx = 0.0;
			double sxy_b = 0.0;
			double sxy_c = 0.0;
			for( j = 0 ; j < trials ; j++ )
			{
				const double s = (double)hw_tab[pb[pos][j] ^ (uint8_t)v];
				sx += s;
				sxx += s * s;
				sxy_b += s * tb[j];
				sxy_c += s * tc[j];
			}
			const double var_s = (sxx - sx * sx / n_d) / (n_d - 1.0);
			const double cov_b = (sxy_b - sx * sum_tb / n_d) / (n_d - 1.0);
			const double cov_c = (sxy_c - sx * sum_tc / n_d) / (n_d - 1.0);
			if( var_s <= 0.0 || var_tb <= 0.0 || var_tc <= 0.0 )
				continue;
			const double r_b = cov_b / sqrt( var_s * var_tb );
			const double r_c = cov_c / sqrt( var_s * var_tc );
			if( r_b * r_b >= 1.0 || r_c * r_c >= 1.0 )
				continue;
			const double z_b = r_b * sqrt( n_d - 2.0 ) / sqrt( 1.0 - r_b * r_b );
			const double z_c = r_c * sqrt( n_d - 2.0 ) / sqrt( 1.0 - r_c * r_c );

			/**
			 *  argmax tracks the most extreme hypothesis regardless of the gate; the gate is monotone in |z|, so a flag exists exactly when the argmax itself is past the gate
			 */
			if( fabs( z_b ) > fabs( max_zb ) )
			{
				max_zb = z_b;
				hyp_at = (pos << 8) | v;
				msg_like = erfc( fabs( z_c ) * M_SQRT1_2 ) * (double)DPA_N_TESTS <= CA_ALPHA;
			}
			if( erfc( fabs( z_b ) * M_SQRT1_2 ) * (double)DPA_N_TESTS <= CA_ALPHA )
				n_flag++;
			if( fabs( z_c ) > fabs( max_zc ) )
			{
				max_zc = z_c;
				ctrl_at = (pos << 8) | v;
			}
		}

	results.max_z = max_zb;
	results.hyp_at = hyp_at;
	results.ctrl_z = max_zc;
	results.ctrl_at = ctrl_at;
	results.msg_like = msg_like;
	results.n_flag = (uint32_t)n_flag;
	results.mu_time = sum_tb / n_d;
	results.sd_time = sqrt( var_tb );
	results.rc = (n_flag == 0);

	return results;
}

//	-------------------------------------------------------------------------------------	API

/**
 *  One trial = one fresh plaintext timed under the base key and under the control key.
 *  Statistics: the hypothesis sweep over both words, the persistence histogram, the noise floor;
 *  all gates two-sided - any occurrence is a measurement, never a fault.
 */
bool ca_eval_dpa( struct ca_context *const ctx , const struct ca_params param )
{
	struct result results[] =
	{
		  { 0 , 0.0 , -1 , 0.0 , -1 , false , 0 , 0 , 0.0 , 0.0 , false }
		, { 1 , 0.0 , -1 , 0.0 , -1 , false , 0 , 0 , 0.0 , 0.0 , false }
		, { 2 , 0.0 , -1 , 0.0 , -1 , false , 0 , 0 , 0.0 , 0.0 , false }
	};
	static uint32_t wins[DPA_CIPHERS][DPA_N_TESTS];	// base-winner histogram - the persistence claim
	memset( wins , 0 , sizeof( wins ) );	// integer array - all-zero bits are valid zeros (no doubles)

	trace_header( ctx , param );
	bool ans = true;

	uint16_t count = 0;
	while( ctx->keepon && count < ctx->num_tests * 40 )
	{
		uint64_t pwd[8];
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );	// fresh key material per iteration

		for( int i = 0 ; i < (int)(sizeof( results ) / sizeof( results[0] )) ; i++ )
		{
			//	fresh result per iteration - no stale maxima (house rule)
			struct result result = { i , 0.0 , -1 , 0.0 , -1 , false , 0 , 0 , 0.0 , 0.0 , false };
			const struct result res = eval_dpa( ctx , param , pwd , result );

			trace_fmt( " %s: bz=%.2f, cz=%.2f, flag=%u, mu=%.2fus, sd=%.2fus"
				, cipher_names[i] , res.max_z , res.ctrl_z , res.n_flag
				, res.mu_time * 1.0e6 , res.sd_time * 1.0e6
			);

			count += 1;
			ca_end_eval( i , ctx , res.rc );
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too

			/**
			 *  the base winner always feeds the persistence histogram - a hypothesis winning repeatedly is the strongest claim, not only the failing iterations'
			 */
			if( res.hyp_at >= 0 )
			{
				wins[i][res.hyp_at]++;
				if( wins[i][res.hyp_at] > results[i].rep )
					results[i].rep = wins[i][res.hyp_at];
			}

			/**
			 *  on FAIL, the word map: the winning hypothesis in both readings - key-dependent candidate (msg=0) or message-intrinsic structure (msg=1)
			 */
			if( !res.rc )
			{
				trace_fmt( "  word map: pos=%d val=%d/%d bz=%.2f cz=%.2f wins=%u flags=%u msg=%u\n"
					, res.hyp_at >> 8 , res.hyp_at & 0xFF , res.hyp_at , res.max_z , res.ctrl_z
					, wins[i][res.hyp_at] , res.n_flag , res.msg_like ? 1 : 0 );
			}

			/**
			 *  aggregate: the flag count sums ALWAYS (the count is the test); the z values keep the worst magnitude (two-sided);
			 *  the noise floor keeps the largest seen; localization comes from the failing iteration only (ca_01 pattern)
			 */
			results[i].n_flag += res.n_flag;
			if( fabs( res.max_z ) > fabs( results[i].max_z ) )
				results[i].max_z = res.max_z;
			if( fabs( res.ctrl_z ) > fabs( results[i].ctrl_z ) )
				results[i].ctrl_z = res.ctrl_z;
			if( res.mu_time > results[i].mu_time )
				results[i].mu_time = res.mu_time;
			if( res.sd_time > results[i].sd_time )
				results[i].sd_time = res.sd_time;
			if( !res.rc )
			{
				results[i].hyp_at = res.hyp_at;
				results[i].ctrl_at = res.ctrl_at;
				results[i].msg_like = res.msg_like;
			}
		}
	}

	FILE *fd = fopen( CRYPTANALYSIS_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		char tmp2[20] = { 0 };

		fprintf( fd , "------\n %-30.30s %14.14s | %12s | %12s | %12s | %12s | %12s | %12s | %14s | %-13s\n"
			, ctx->label , ca_qty_size( ctx , tmp2 ) , "cpa z" , "hyp @" , "ctrl z" , "ctrl @" , "flags" , "rep" , "mu us" , "Status" );
		fprintf( fd , " ----------------------------------------------|-%12s-|-%12s-|-%12s-|-%12s-|-%12s-|-%12s-|-%14s-|-%11s\n"
			, "------------" , "------------" , "------------" , "------------" , "------------" , "------------" , "--------------" , "-----------" );

		for( int i = 0 ; i < (int)(sizeof( results ) / sizeof( results[0] )) ; i++ )
			fprintf( fd , " %45s | %12.2f | %12d | %12.2f | %12d | %12u | %12u | %14.2f | %s\n"
				, cipher_names[i] , results[i].max_z , results[i].hyp_at
				, results[i].ctrl_z , results[i].ctrl_at , results[i].n_flag
				, results[i].rep , results[i].mu_time * 1.0e6
				, ca_passed( i , ctx ) ? "PASS" : "**FAIL" );
		fclose( fd );
	}
	return ans;
}
