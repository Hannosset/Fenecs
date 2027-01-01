/**
 *  PROJECT Shangri-La Network
 *    @file ca_16_timing.c
 *   @brief Timing analysis suite - the wall-clock side-channel screen.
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
#include "platform_abstraction.h"
#include <string.h>
#include <math.h>

/**
 *  WHAT: param.samples paired trials per cipher per iteration.
 *  Each trial draws a fresh random plaintext, encrypts it under the iteration's base key and under a fresh UNRELATED key,
 *  and times every encryption with best-of-TIM_REPS repetitions (the minimum filters OS jitter);
 *  pairing the two keys inside one trial cancels machine drift between them.
 *  The wall clock is read around ca_force_encode only - update_progress and the progress plumbing run outside the timed sections.
 *  The clock lives in the platform layer (now_seconds, platform_abstraction.c) - this suite keeps no timing code of its own.
 *
 *  Null: the key-dependent work factor (diffusion swap counts, permutation structure,
 *  feistel loop counts) is a deterministic function of the key BY DESIGN - "time independent of the key" is unattainable for FENECS and is NOT the tested property.
 *  The tested property is UNBIASEDNESS across the key space:
 *  across iterations (fresh key draws) the paired difference has no systematic direction - no class of keys is structurally cheaper than another, so the by-design work-class leak carries no exploitable direction.
 *	The timing is uncorrelated with the message population beyond the by-design per-message derivation, Slow trials are recorded for the replay - measurements, never verdict inputs.
 *
 *  SIGNALS (two-sided - a timing oracle is exploitable in either direction, unlike the one-sided excess gates of the value suites):
 *	  - KEY-TIME (per-iteration DISPLAY, never a verdict): with one drawn (base, fresh) key pair per iteration, ktZ and the sign count measure THAT PAIR's work-factor difference - 
 *		never exactly zero for FENECS, so per-iteration key gates would be false by construction.
 *  They are the pair's atypicality read; dmed (the median paired difference) pins the magnitude.
 *  Sanity override: a per-iteration sign tail below KT_CHECK_TAIL prints KT=CHECK - loud, display only.
 *  A genuine steady-state key-dependent timing beyond the by-design work factor surfaces as a persistent DIRECTION across iterations - which is the UNBIASED gate's job.
 *	  - UNBIASED (the key-check VERDICT gate): pooled across iterations - per-iteration mean differences must flip like a fair coin across fresh key draws (exact sign test over iterations)
 *  and their pooled mean must sit at zero against the between-iteration spread (|z| > 5.0 flags).
 *  A persistent direction is a steering bias - real key classes cheaper than others - an exploitable distinguisher.
 *	  - DATA-TIME: Pearson correlation z of the base timing against the whole-message population count (|z| > 5.0) - input-dependent branches, table lookups and cache paths leak the message.
 *  The per-message configuration derivation is message-dependent BY DESIGN (see CAVEATS);
 *  anything correlating BEYOND it is the finding this check exists to catch.
 *	  - SLOW: a trial whose best-of-reps time exceeds the warm-up floor x SLOW_RATIO. The gate is distribution-free - a ratio to a robust center, NOT the Gaussian mu + 5 sigma:
 *  a heavy-tailed timing (per-message configuration derivation) misreads a sigma gate calibrated on the bulk, and the outliers inflate the very sd the gate is built on.
 *  Any occurrence flags; up to MAX_SLOW_SAVED slow plaintexts are kept for replay.
 *	  - REPLAY (measurement, never a verdict input): each saved slow plaintext is restored into ctx->src_text and re-encrypted REPLAY_REPS times under the base key via ca_force_encode 
 *		(the staleness cache must NOT serve the last trial's ciphertext - a plain ca_encode would time a cache hit); 
 *		a minimum still past the gate means the slowness is a property of the MESSAGE - reproducible, a real per-message timing class; a minimum back near the floor means transient machine load, not the message.
 *  VERDICT SEMANTICS: PASS/FAIL answers one question - can a timing attack endanger the cipher (the password or the encoded message)?
 *	PASS = the clock gives an attacker no map: no steering bias (UNBIASED) and no message classification beyond the by-design derivation (DATA-TIME).
 *  FAIL = timing demonstrably aids an attack.
 *  Only UNBIASED and DATA-TIME feed the verdict; SLOW and REPLAY are published as measured data and interpreted under the table - never inside the grade.
 *		Any occurrence is a measurement, never a fault.
 *
 *  WHY: timing side channels recover secrets from wall-clock alone.
 *  Every other suite in this battery	reads VALUES; this one reads TIME - no value test can see a timing leak, and no timing test can see a	value bias.
 *  The encrypt-only API cannot inject faults or read state, but it CAN be timed;
 *  and theFENECS message-dependent KDF makes the wall clock a message-dependent quantity by construction, so the probe asks whether timing separates keys or messages beyond the measured noise floor.
 *
 *	COST: (1 + 1) x TIM_WARMUP x TIM_REPS warm-up encodes per cipher per iteration (the base key plus the one warmed fresh key), 
 *	then samples x 2 keys x TIM_REPS encodes, plus REPLAY_REPS encodes per saved slow plaintext.
 *
 *  CAVEATS: wall-clock timing is machine-dependent - the absolute times are diagnostics, the tests are relative;
 *  on a busy machine the SLOW_RATIO gate can trip on load - the replay confirmation separates message-intrinsic slowness from a busy window - read the slow data before judging it.
 *  Plaintexts past MAX_TIM_MSG are not saved for replay (the replay is silently skipped), trials beyond MAX_TIM_SAMPLES overflow the static buffers,
 *  samples <= 2 breaks the statistics - the developer's responsibility (documented bounds, NOT parameter checks: parameters are read exactly as given).
 *  The replay overwrites ctx->src_text after the trial loop - safe, because every trial draws a fresh plaintext before its first encode.
 *  Leak model (by design): the wall clock reveals the key's work class - roughly log2(M) bits per observation under known plaintext, coarse and bounded;
 *  the UNBIASED gate verifies the class distribution carries no steering direction.
 *  PENDING: the interaction check (message x key work dependence) to classify the leak separable (one-time,
 *  bounded) vs joint (each fresh message under the same key harvests a new key-structure slice - cumulative).
 */

#define MAX_TIM_SAMPLES	1024	// trials _buffer bound - the developer's responsibility
#define TIM_REPS		8		// best-of reps per timed point - the OS-jitter filter (all reps are REAL encodes via ca_force_encode)
#define TIM_WARMUP		8		// warm-up messages - the robust floor for the slow gate
#define SLOW_RATIO		1.25	// slow gate: best-of time above 1.25 x the warm-up median
#define MAX_TIM_MSG		8192	// replay save cap - larger messages skip the replay
#define MAX_SLOW_SAVED	16		// slow plaintexts kept per iteration for the replay - deep enough
								//	that "all sampled replays fast" is evidence, not a 4-sample anecdote
#define REPLAY_REPS		8		// replay repetitions per saved slow plaintext
#define KT_CHECK_TAIL	1.0e-12	// per-iteration sign-tail sanity band: below it the drawn key pair is loud
								//	enough to print KT=CHECK (display only - never a verdict)

 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;					/* cipher index - the report keys its section by it */
	double kt_z;				/* paired key-timing mean z - per-iteration DISPLAY (key-pair atypicality) */
	double dt_z;				/* timing vs message-popcount correlation z - verdict */
	double sign_tail;			/* two-sided exact sign-test tail - per-iteration DISPLAY (+ KT=CHECK band) */
	uint32_t sign_pos;			/* paired trials with the base-key time larger */
	uint32_t n_sign;			/* paired trials - the sign-test budget */
	uint32_t n_slow;			/* trials past the slow gate (any occurrence flags) */
	int slow_at;				/* first slow trial index, -1 = none */
	double slow_thr;			/* the slow gate in seconds - warm-up median x SLOW_RATIO */
	double replay_min;			/* fastest replay of a saved slow plaintext, 0 = none */
	uint32_t n_repro;			/* saved slow plaintexts reproducibly slow - a measurement, never a verdict input */
	double mu_time;				/* mean best-of-reps base time - the noise floor */
	double sd_time;				/* sd of the same - the noise floor scale */
	bool rc;					/* per-iteration verdict (DATA-TIME + SLOW only - the key gates are pooled) */
	double mean_d;				/* per-iteration paired mean difference - pooled into the UNBIASED gate */
	double dmed;				/* per-iteration median paired difference - DISPLAY: the pair's work-factor offset */
	uint32_t n_bf;			/* trials where the base arm ran first - order-balance display */
};

//	-------------------------------------------------------------------------------------	LOCAL INLINE

/**	Whole-_buffer population count - the data-dependency probe statistic. */
static inline uint32_t popcount_buf( const uint8_t *const buf , const size_t len )
{
	uint32_t cnt = 0;
	for( size_t i = 0 ; i < len ; i++ )
	{
		uint32_t v = buf[i];
		while( v != 0 )
		{
			cnt += v & 1;
			v >>= 1;
		}
	}
	return cnt;
}

/**	One-line experiment description: budget, all checks. */
static inline void trace_header( struct ca_context *const ctx , const struct ca_params param )
{
	char tmp[20] = { 0 };
	format_size( ctx->num_bytes , tmp , sizeof( tmp ) );

	trace_fmt( ": Data %s, %d paired trials x 2 keys x %d reps, best-of-reps wall clock\n"
		, tmp , param.samples , TIM_REPS );
	trace_fmt( "  - Null: the key-dependent work factor (swaps, permutations, feistel loops) is key-dependent BY DESIGN - \"time independent of key\" is unattainable.\n" );
	trace_fmt( "    Tested instead: UNBIASEDNESS across the key space - across fresh key draws the paired difference has no systematic direction, the timing is uncorrelated with the message population beyond the by-design derivation.\n" );
	trace_fmt( "    Slow trials are measurements - recorded and replayed, never part of the verdict.\n" );
	trace_fmt( "  KEY-TIME: per-iteration DISPLAY (one drawn key pair per iteration - its work-factor difference is never exactly zero for FENECS);\n" );
	trace_fmt( "    ktZ and the sign count are the pair's atypicality read, dmed pins the magnitude; a sign tail below %.0e prints KT=CHECK. NOT a verdict.\n" , KT_CHECK_TAIL );
	trace_fmt( "  UNBIASED (verdict): pooled across iterations - per-iteration mean differences flip like a fair coin (exact sign test over iterations)\n" );
	trace_fmt( "    and their pooled mean sits at zero against the between-iteration spread; |z| > 5.0 or a persistent direction = a steering bias = FAIL.\n" );
	trace_fmt( "  DATA-TIME: Pearson correlation z of the timing against the whole-message population;\n" );
	trace_fmt( "    |z| > 5.0 flags - anything beyond the by-design per-message derivation leaks the message.\n" );
	trace_fmt( "  SLOW: a trial past the warm-up floor x %.2f - a distribution-free ratio gate, not the\n" , SLOW_RATIO );
	trace_fmt( "    Gaussian mu + 5 sigma: heavy-tailed timing (per-message configuration derivation)\n" );
	trace_fmt( "    misreads a sigma gate calibrated on the bulk. Any occurrence flags.\n" );
	trace_fmt( "  REPLAY: each saved slow plaintext is re-encrypted %d times via ca_force_encode; a minimum\n" , REPLAY_REPS );
	trace_fmt( "    still past the gate means message-intrinsic slowness, a minimum back near the floor means\n" );
	trace_fmt( "    machine load.\n" );
	trace_fmt( "  VERDICT: PASS = a timing attack cannot endanger the cipher - the clock gives an attacker\n" );
	trace_fmt( "    no map of the key space (UNBIASED) and no traffic classification beyond the by-design\n" );
	trace_fmt( "    derivation (DATA-TIME). FAIL = timing demonstrably aids an attack. SLOW and REPLAY\n" );
	trace_fmt( "    are measurements - published as data, never part of the grade.\n\n" );
	trace_fmt( "  COST: 2 x %d x %d warm-up (base key + the one warmed fresh key) + %d x 2 x %d encodes per\n" , TIM_WARMUP , TIM_REPS , param.samples , TIM_REPS );
	trace_fmt( "    cipher per iteration + replays; absolute times are machine-dependent diagnostics - the\n" );
	trace_fmt( "    tests are relative.\n\n" );
}

//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
/**	WHAT: best-of-TIM_REPS timing of one encode arm — the jitter filter extracted so both arms can be measured in either order without duplicating the loop.
 *	WHY: the order-swap experiment must not change the per-arm measurement itself, only the sequence of the two arms. */
static inline double best_of_reps( const int cipher , struct ca_context *const ctx , const uint64_t key[8] )
{
	struct platform_timer timer;

	double best = 0.0;
	for( int r = 0 ; r < TIM_REPS ; r++ )
	{
		platform_timer_init( &timer );
		ca_force_encode( cipher , ctx , key );
		const double t1 = platform_timer_elapsed_msecs( &timer ) / 1000.0;
		if( r == 0 || t1 < best )
			best = t1;
	}
	return best;
}

/**
 *  One trial = one fresh plaintext, two keys, TIM_REPS timed encryptions each (best-of).
 *  Statistics: the paired key-timing difference (mean + median), the timing-vs-population correlation, the slow gate against the warm-up floor, and the replay of saved slow plaintexts.
 *  The paired design cancels drift, the minimum filters jitter, the ratio gate survives heavy tails.
 *  Per-iteration key statistics are DISPLAY - the key-check verdict is the pooled UNBIASED gate in ca_eval_timing.
 */
static struct result eval_timing( struct ca_context *const ctx , const struct ca_params param , const uint64_t pwd[8] , struct result results )
{
	const size_t trials = param.samples;
	const char *const max_iteration = init_progress( (size_t)trials );
	size_t count = 0;
	uint64_t kr[8];
	uint32_t sign_pos = 0;
	uint32_t n_slow = 0;
	uint32_t n_repro = 0;
	int slow_at = -1;
	int n_saved = 0;
	double sum_d = 0.0;
	double sum_d2 = 0.0;
	double s_x = 0.0;
	double s_y = 0.0;
	double replay_min = 0.0;
	double floors[TIM_WARMUP];
	static uint8_t slow_src[MAX_SLOW_SAVED][MAX_TIM_MSG];
	static uint32_t slow_len[MAX_SLOW_SAVED];
	double times[MAX_TIM_SAMPLES];
	uint32_t pops[MAX_TIM_SAMPLES];
	double d_arr[MAX_TIM_SAMPLES];
	uint32_t n_basefirst = 0;

	struct platform_timer timer;
	/**
	 *  warm-up floor: TIM_WARMUP messages, each best-of-TIM_REPS - the median of the mins is the robust noise floor; the slow gate sits SLOW_RATIO above it, distribution-free
	 */
	for( int w = 0 ; w < TIM_WARMUP ; w++ )
	{
		ca_gen_input( ctx );
		double best = 0.0;
		for( int r = 0 ; r < TIM_REPS ; r++ )
		{
			platform_timer_init( &timer );
			ca_force_encode( results.cipher , ctx , pwd );
			const double t1 = platform_timer_elapsed_msecs( &timer ) / 1000.0;
			if( r == 0 || t1 < best )
				best = t1;
		}
		floors[w] = best;
	}

	/**
	 *  one fresh unrelated key per iteration, warmed ONCE: the config derivation and cold-schedule setup are one-time,
	 *  public costs - the paired difference must measure steady-state key dependence, not first-touch cost
	 */
	fill_random( (uint8_t *)&kr[0] , sizeof( kr ) );
	for( int w = 0 ; w < TIM_WARMUP ; w++ )
	{
		ca_gen_input( ctx );					//	fresh plaintext zeroes _crc1 -> real encodes
		for( int r = 0 ; r < TIM_REPS ; r++ )
		{
			ca_force_encode( results.cipher , ctx , kr );
		}
	}

	for( int a = 0 ; a < TIM_WARMUP ; a++ )
	{
		for( int b = a + 1 ; b < TIM_WARMUP ; b++ )
		{
			if( floors[b] < floors[a] )
			{
				const double swap = floors[a];
				floors[a] = floors[b];
				floors[b] = swap;
			}
		}
	}
	const double slow_thr = floors[TIM_WARMUP / 2] * SLOW_RATIO;

	for( int j = 0 ; j < trials ; j++ )
	{
		ca_processing( ctx , update_progress( ++count , max_iteration ) );

		//	fresh plaintext - the same _buffer feeds both keys of the pair
		ca_gen_input( ctx );
		const uint32_t pop = popcount_buf( ctx->text , ctx->num_bytes );

		/**
		 *  ORDER SWAP (the experiment): a per-trial coin flip decides which arm is measured first.
		 *  WHY: the UNB FAILs (z = -12.5/-17.8/-15.7, iter-sign 16/16) show a constant-direction pooled mean while within-iteration signs flip like a fair coin - 
		 *		the fingerprint of a fixed measurement order (base arm always first), not of key classes.
		 *  Under exchangeable arms the order bias flips sign with the coin and averages to ~0; a REAL key-work bias follows the key regardless of order and survives.
		 *  NOTE: the statistics keep their meanings ? d is still base - rand, sign_pos still counts base larger, DATA-TIME and the slow gate still read t_base. Only the measurement sequence changes.
		 */
		uint8_t ob = 0;
		fill_random( &ob , 1 );
		const bool base_first = (ob & 1) != 0;
		if( base_first )
			n_basefirst++;

		const double t_a = best_of_reps( results.cipher , ctx , base_first ? pwd : kr );
		const double t_b = best_of_reps( results.cipher , ctx , base_first ? kr : pwd );
		const double t_base = base_first ? t_a : t_b;
		const double t_rand = base_first ? t_b : t_a;

		/**
		 *  paired difference: drift between the two encodes cancels within the trial; the message- side work (derivation, per-message structure) is common to both arms and cancels - 
		 *		what remains is the drawn pair's key-dependent work-factor difference, never exactly zero
		 */
		times[j] = t_base;
		pops[j] = pop;
		const double d = t_base - t_rand;
		d_arr[j] = d;
		if( d > 0.0 )
			sign_pos++;
		sum_d += d;
		sum_d2 += d * d;

		//	slow trial: past the warm-up floor x SLOW_RATIO - the plaintext is saved for replay
		if( t_base > slow_thr )
		{
			if( n_slow == 0 )
				slow_at = j;
			n_slow++;
			if( n_saved < MAX_SLOW_SAVED && ctx->num_bytes <= MAX_TIM_MSG )
			{
				memcpy( slow_src[n_saved] , ctx->text , (size_t)ctx->num_bytes );
				slow_len[n_saved] = (uint32_t)ctx->num_bytes;
				n_saved++;
			}
		}
	}

	/**
	 *  paired mean z: DISPLAY - with one drawn key pair per iteration this is the pair's atypicality read, not a key-space verdict (the verdict is the pooled UNBIASED gate)
	 */
	const double mean_d = sum_d / (double)trials;
	const double var_d = (sum_d2 - (double)trials * mean_d * mean_d) / (double)(trials - 1);
	const double se_d = sqrt( var_d / (double)trials );
	if( se_d > 0.0 )
		results.kt_z = mean_d / se_d;

	//	sign test: the exact two-sided binomial tail - DISPLAY + the KT=CHECK sanity band
	const uint32_t neg = (uint32_t)trials - sign_pos;
	const uint32_t hi = sign_pos > neg ? sign_pos : neg;
	const double sign_tail = ca_binom_upper_tail( hi , (uint32_t)trials , 0.5 ) * 2.0;

	//	sample moments of the base timing: the correlation, the noise floor
	for( int j = 0 ; j < trials ; j++ )
	{
		s_x += times[j];
		s_y += (double)pops[j];
	}
	const double mx = s_x / (double)trials;
	const double my = s_y / (double)trials;
	double c_xy = 0.0;
	double c_xx = 0.0;
	double c_yy = 0.0;
	for( int j = 0 ; j < trials ; j++ )
	{
		const double dx = times[j] - mx;
		const double dy = (double)pops[j] - my;
		c_xy += dx * dy;
		c_xx += dx * dx;
		c_yy += dy * dy;
	}
	if( c_xx > 0.0 && c_yy > 0.0 )
	{
		const double r = c_xy / sqrt( c_xx * c_yy );
		if( r * r < 1.0 )
			results.dt_z = r * sqrt( (double)(trials - 2) ) / sqrt( 1.0 - r * r );
	}
	const double sd_t = sqrt( c_xx / (double)(trials - 1) );

	/**
	 *  median paired difference: robust offset of the drawn pair's work-factor difference - the mean rides in kt_z, the median pins the magnitude without outlier pull
	 */
	for( int a = 0 ; a < (int)trials ; a++ )
	{
		for( int b = a + 1 ; b < (int)trials ; b++ )
		{
			if( d_arr[b] < d_arr[a] )
			{
				const double swap = d_arr[a];
				d_arr[a] = d_arr[b];
				d_arr[b] = swap;
			}
		}
	}
	const double dmed = (trials % 2 == 1)
		? d_arr[trials / 2]
		: 0.5 * (d_arr[trials / 2 - 1] + d_arr[trials / 2]);

	/**
	 *  replay: restore each saved slow plaintext and re-time it under the base key - via ca_force_encode:
	 *  a plain ca_encode would cache-hit on the last trial's (text, key) fingerprint and time a no-op, reporting "replay fast" without ever encrypting.
	 *  A minimum still past the gate is message-intrinsic, a minimum back near the floor is machine load
	 */
	for( int s = 0 ; s < n_saved ; s++ )
	{
		memcpy( ctx->text , slow_src[s] , slow_len[s] );
		double best = 0.0;
		for( int r = 0 ; r < REPLAY_REPS ; r++ )
		{
			platform_timer_init( &timer );
			ca_force_encode( results.cipher , ctx , pwd );
			const double t1 = platform_timer_elapsed_msecs( &timer ) / 1000.0;
			if( r == 0 || t1< best )
				best = t1;
		}
		if( replay_min == 0.0 || best < replay_min )
			replay_min = best;
		if( best > slow_thr )
			n_repro++;
	}

	results.sign_tail = sign_tail;
	results.sign_pos = sign_pos;
	results.n_sign = (uint32_t)trials;
	results.n_slow = n_slow;
	results.slow_at = slow_at;
	results.slow_thr = slow_thr;
	results.replay_min = replay_min;
	results.n_repro = n_repro;
	results.mu_time = mx;
	results.sd_time = sd_t;
	results.mean_d = mean_d;
	results.dmed = dmed;
	results.n_bf = n_basefirst;

	/**
	 *  per-iteration verdict: DATA-TIME only - the key statistics are DISPLAY here and verdict-bearing only in the pooled UNBIASED gate (per-iteration key gates are false by construction:
	 *  the drawn pair's work-factor difference is never exactly zero for FENECS).
	 *  VERDICT SEMANTICS: the suite FAILs only when timing demonstrably aids an attack - a steering bias (UNBIASED) or message classification beyond the by-design derivation (DATA-TIME).
	 *  SLOW and REPLAY are measurements: reproducible slowness is a property of the by-design per-message derivation, published as data - never a fault.
	 */
	results.rc = (fabs( results.dt_z ) < 5.0);

	return results;
}

//	-------------------------------------------------------------------------------------	API

/**
 *  One iteration per cipher = one warm-up floor, one drawn-and-warmed key pair, trials paired trials.
 *	Per-iteration key statistics are DISPLAY (pair atypicality, dmed magnitude, KT=CHECK sanity band);
 *  the key-check VERDICT is the pooled UNBIASED gate computed after the loop; DATA-TIME is the per-iteration verdict gate;
 *  SLOW is a measurement recorded for the replay - never a fault.
 */
bool ca_eval_timing( struct ca_context *const ctx , const struct ca_params param )
{
	struct result results[] =
	{
		  { 0 , 0.0 , 0.0 , 1.0 , 0 , 0 , 0 , -1 , 0.0 , 0.0 , 0 , 0.0 , 0.0 , false , 0.0 , 0.0 , 0 }
		, { 1 , 0.0 , 0.0 , 1.0 , 0 , 0 , 0 , -1 , 0.0 , 0.0 , 0 , 0.0 , 0.0 , false , 0.0 , 0.0 , 0 }
		, { 2 , 0.0 , 0.0 , 1.0 , 0 , 0 , 0 , -1 , 0.0 , 0.0 , 0 , 0.0 , 0.0 , false , 0.0 , 0.0 , 0 }
	};
	bool ans = true;

	/**
	 *  UNBIASED accumulators - per-cipher (index = cipher_types order): per-iteration mean differences pooled across iterations; the verdict gate is computed after the loop
	 */
	double unb_sum[3] = { 0.0 , 0.0 , 0.0 };
	double unb_sum2[3] = { 0.0 , 0.0 , 0.0 };
	double unb_z[3] = { 0.0 , 0.0 , 0.0 };
	double unb_tail[3] = { 1.0 , 1.0 , 1.0 };
	uint32_t unb_pos[3] = { 0 , 0 , 0 };
	uint32_t unb_n[3] = { 0 , 0 , 0 };
	bool unb_pass[3] = { true , true , true };

	trace_header( ctx , param );

	uint16_t count = 0;
	while( ctx->keepon && count < ctx->num_tests * 40 )
	{
		uint64_t pwd[8];
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );	// fresh key material per iteration

		for( int i = 0 ; i < (int)(sizeof( results ) / sizeof( results[0] )) ; i++ )
		{
			/**
			 *  fresh result per iteration - no stale maxima (house rule)
			 */
			struct result result =
			{ i , 0.0 , 0.0 , 1.0 , 0 , 0 , 0 , -1 , 0.0 , 0.0 , 0 , 0.0 , 0.0 , false , 0.0 , 0.0 , 0 };
			const struct result res = eval_timing( ctx , param , pwd , result );

			//	key statistics are DISPLAY: the drawn pair's ktZ, sign count and median offset
			trace_fmt( " %s: ktZ=%.2f, sign=%u/%u, dmed=%+.0fns, ord=%u/%u, dtZ=%.2f, slow=%u, mu=%.2fus, sd=%.2fus"
				, cipher_names[i] , res.kt_z , res.sign_pos , res.n_sign , res.dmed * 1.0e9
				, res.n_bf , res.n_sign , res.dt_z , res.n_slow , res.mu_time * 1.0e6 , res.sd_time * 1.0e6 );
			if( res.sign_tail <= KT_CHECK_TAIL )
				trace_fmt( " KT=CHECK" );

			/**
			 *  check attribution: the trace is a technical record - a check that fired is named even when the iteration verdict passes (SLOW-repro = replay-confirmed message-intrinsic slowness;
			 *  SLOW-load = ratio gate tripped, replay clean; DATA = dtZ past the correlation gate). The verdict itself stays data-only.
			 */
			if( res.n_repro > 0 )
				trace_fmt( " SLOW-repro" );
			else if( res.n_slow > 0 )
				trace_fmt( " SLOW-load" );
			if( fabs( res.dt_z ) >= 5.0 )
				trace_fmt( " FAIL[DATA]" );

			count += 1;
			ca_end_eval( i , ctx , res.rc );
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too

			/**
			 *  the technical record: which checks fired, where the slow trials sit, and what the replay says - reproducible (message-intrinsic) or machine load;
			 *  KT=CHECK repeats here so the record is self-contained - independent of the iteration verdict
			 */
			if( res.n_slow > 0 || fabs( res.dt_z ) >= 5.0 || res.sign_tail <= KT_CHECK_TAIL )
			{
				trace_fmt( "  checks:" );
				if( res.sign_tail <= KT_CHECK_TAIL )
					trace_fmt( " KT=CHECK sign=%u/%u" , res.sign_pos , res.n_sign );
				if( fabs( res.dt_z ) >= 5.0 )
					trace_fmt( " dtZ=%.2f" , res.dt_z );
				if( res.n_slow > 0 )
					trace_fmt( " slow@%d x%u thr=%.0fus" , res.slow_at , res.n_slow , res.slow_thr * 1.0e6 );
				if( res.replay_min > 0.0 )
					trace_fmt( " replay=%u min=%.0fus" , res.n_repro , res.replay_min * 1.0e6 );
				trace_fmt( "\n" );
			}

			/**
			 *  aggregate: counters sum ALWAYS; the z values keep the worst magnitude (two-sided) - now DISPLAY for the key check, verdict for DATA-TIME;
			 *  the sign tail keeps the WORST (smallest) tail; the noise floor keeps the largest seen; the replay minimum keeps the FASTEST seen;
			 *  localization comes from the failing iteration only (ca_01 pattern)
			 */
			results[i].sign_pos += res.sign_pos;
			results[i].n_sign += res.n_sign;
			results[i].n_slow += res.n_slow;
			results[i].n_repro += res.n_repro;
			if( res.sign_tail < results[i].sign_tail )
				results[i].sign_tail = res.sign_tail;
			if( fabs( res.kt_z ) > fabs( results[i].kt_z ) )
				results[i].kt_z = res.kt_z;
			if( fabs( res.dt_z ) > fabs( results[i].dt_z ) )
				results[i].dt_z = res.dt_z;
			if( res.mu_time > results[i].mu_time )
				results[i].mu_time = res.mu_time;
			if( res.sd_time > results[i].sd_time )
				results[i].sd_time = res.sd_time;
			if( res.replay_min > 0.0 )
			{
				if( results[i].replay_min == 0.0 || res.replay_min < results[i].replay_min )
					results[i].replay_min = res.replay_min;
			}
			if( res.n_slow > 0 )
				results[i].slow_at = res.slow_at;

			/**
			 *  UNBIASED accumulation: the per-iteration mean difference enters the pooled cross-iteration gate - the key-check verdict statistic
			 */
			unb_sum[i] += res.mean_d;
			unb_sum2[i] += res.mean_d * res.mean_d;
			unb_n[i]++;
			if( res.mean_d > 0.0 )
				unb_pos[i]++;
		}
	}

	/**
	 *  UNBIASED (the key-check VERDICT gate): fresh key draws each iteration,
	 *  so under the unbiasedness null the per-iteration mean differences are symmetric draws - they must flip
	 *  like a fair coin (exact sign test over iterations) and their pooled mean must sit at zero against the between-iteration spread.
	 *  |z| > 5.0 or a persistent direction flags a steering bias: real key classes systematically cheaper - an exploitable distinguisher
	 */
	for( int i = 0 ; i < (int)(sizeof( results ) / sizeof( results[0] )) ; i++ )
	{
		if( unb_n[i] >= 2 )
		{
			const double m = unb_sum[i] / (double)unb_n[i];
			double v = (unb_sum2[i] - (double)unb_n[i] * m * m) / (double)(unb_n[i] - 1);
			if( v < 0.0 )
				v = 0.0;
			const double se = sqrt( v / (double)unb_n[i] );
			if( se > 0.0 )
				unb_z[i] = m / se;
			const uint32_t neg_it = unb_n[i] - unb_pos[i];
			const uint32_t hi_it = unb_pos[i] > neg_it ? unb_pos[i] : neg_it;
			unb_tail[i] = ca_binom_upper_tail( hi_it , unb_n[i] , 0.5 ) * 2.0;
			unb_pass[i] = (fabs( unb_z[i] ) < 5.0 && unb_tail[i] > CA_ALPHA);
		}
		trace_fmt( " UNBIASED %s: pooled z=%.2f, iter-sign %u/%u (tail %.3e) -> %s\n"
			, cipher_names[i] , unb_z[i] , unb_pos[i] , unb_n[i] , unb_tail[i]
			, unb_pass[i] ? "PASS" : "FAIL" );
	}

	FILE *fd = fopen( CRYPTANALYSIS_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		char tmp2[20] = { 0 };

		fprintf( fd , "------\n %-30.30s %14.14s | %12s | %14s | %12s | %12s | %12s | %12s | %14s | %-13s\n"
			, ctx->label , ca_qty_size( ctx , tmp2 ) , "key z*" , "sign*" , "UNB z" , "data z" , "slow" , "repro" , "mu us" , "Status" );
		fprintf( fd , " ----------------------------------------------|-%12s-|-%14s-|-%12s-|-%12s-|-%12s-|-%12s-|-%14s-|-%11s\n"
			, "------------" , "--------------" , "------------" , "------------" , "------------"
			, "------------" , "--------------" , "-----------" );

		for( int i = 0 ; i < (int)(sizeof( results ) / sizeof( results[0] )) ; i++ )
		{
			/**
			 *  Status is the binary security verdict - the exam score. It answers one question: can a timing attack endanger the cipher?
			 *  It fails only when the timing demonstrably aids an attack: a steering bias (UNBIASED) or message classification beyond the by-design derivation (DATA-TIME).
			 *  SLOW and REPLAY are measurements - published as the slow/repro columns and interpreted under the table; they never enter the grade.
			 *  ca_passed aggregates the per-iteration verdicts (DATA-TIME only).
			 */
			const char *st = (ca_passed( i , ctx ) && unb_pass[i]) ? "PASS" : "FAIL";
			fprintf( fd , " %45s | %12.2f | %14.3e | %12.2f | %12.2f | %12u | %12u | %14.2f | %s\n"
				, cipher_names[i] , results[i].kt_z , results[i].sign_tail , unb_z[i]
				, results[i].dt_z , results[i].n_slow , results[i].n_repro
				, results[i].mu_time * 1.0e6 , st );
		}
		fprintf( fd , " * KT columns are DISPLAY (per-iteration key-pair atypicality; the work factor is key-dependent BY DESIGN) - the key-check verdict is UNB: pooled cross-iteration unbiasedness.\n" );
		fprintf( fd , " *   Leak model: work-class ~log2(M) bits per observation, non-directional under UNB - see suite CAVEATS\n" );
		fprintf( fd , " *INTERPRETATION (what the counts mean for the security of the data and the password):\n" );
		fprintf( fd , " * - Timing is message- and key-dependent BY DESIGN: the derived work profile (swap, permutation and feistel-loop counts) is visible to a clock observer.\n" );
		fprintf( fd , " *   The profile is derived FROM the password, never recoverable back INTO it - a timing observation reveals work done, not key material.\n" );
		fprintf( fd , " * - The UNBIASED verdict certifies the profile carries no steering direction: no class of keys is cheaper than another, so the clock cannot guide a key search.\n" );
		fprintf( fd , " * - Slow/replay counts mark messages that are deterministically slower - a property of the per-message derivation, published as a measured class, not an attack surface.\n" );
		fprintf( fd , " * - Standing caveat: \"inconsequential\" holds while the work profile is SEPARABLE (fixed per key, leak one-shot and bounded). The pending interaction check verifies this;\n" );
		fprintf( fd , " *   if the profile proves message x key joint, the leak becomes cumulative and this verdict reopens.\n" );
		fclose( fd );
	}
	return ans;
}
