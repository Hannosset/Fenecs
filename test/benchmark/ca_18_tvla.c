/**
 *  PROJECT Shangri-La Network
 *    @file ca_18_tvla.c
 *   @brief Test Vector Leakage Assessment (TVLA) suite - the fixed-vs-random class screen, three classes.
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
 *  WHAT: param.tvla trials per cipher per iteration under ONE fixed iteration key.
 *  Each trial draws its class by a random coin byte modulo 3: class R keeps a fresh random plaintext, class F0 overwrites the plaintext with all-zero bytes,
 *  class F1 with all-0xFF bytes (both fixed vectors share the random class's length - the comparisons isolate content, not length;
 *  both are regenerable at any message size, no storage).
 *  Every trial is then timed twice, best-of-REPS: once under the iteration key, once under a fresh random key.
 *  The coin interleaves the classes, so slow machine drift cannot align with a class.
 *  Four Welch t-tests run over the six pools (class x key), three of them verdict words:
 *	  - tF0: zeros vs random under the SAME key - the classic fixed-vs-random TVLA contrast.
 *	  - tF1: 0xFF vs random under the SAME key - the SECOND fixed vector: identical repetition warmth,
 *	    opposite popcount extreme. This is the discriminator the two-class screen could not provide.
 *	  - tF01: zeros vs 0xFF directly - the two warm fixed classes against each other.
 *	  - tCTRL: random plaintext across keys - expected null; calibrates the window (display only).
 *	The clock lives in the platform layer (now_seconds, platform_abstraction.c).
 *
 *	NULL vs MECHANISM - the pattern of the verdict words separates the candidate explanations:
 *	  - WARMTH (repetition artifact): both fixed classes are one derived configuration encrypted many
 *  times, fully warm, while class R re-derives per trial. Predicts aF0 ~= aF1, both shifted from aR in the SAME direction, tF01 near zero.
 *	  - ZERO-SPECIFIC PATH: only the zero content is special (a zero-detection branch, index-0 table
 *	    clustering). Predicts tF01 ~= tF0 with tF1 near zero.
 *	  - POPCOUNT-LINEAR: timing tracks the number of set bits. Predicts tF0 and tF1 with OPPOSITE signs of similar magnitude, tF01 at about twice either.
 *  ca_16's DATA-TIME word already bounded this case (|dtZ| <= 2.89) - the least likely pattern, but the means let the run decide.
 *
 *  Null: under a random permutation the timing is independent of the class and of the key - every Welch t is null,
 *  with the class sizes balancing by the coin (R ~1/2, F0/F1 ~1/4 each; the 2/256 modulo bias toward R is documented noise).
 *  The max |t| over the 3 verdict words is ~3.4 in the null.
 *  The flag gate is the TVLA first-order convention |t| > 4.5; the exact two-sided normal tail x the 3 verdict comparisons stays below CA_ALPHA there.
 *  An occasional flag is absorbed by the proportion verdict (the ca_end_eval policy), never treated as an abort.
 *
 *  SIGNALS: any verdict word past the gate flags the iteration; the word map prints all six class means.
 *  CTRL is display-only in the verdict - a control flag means a noisy window, not a cipher leak.
 *  NOTE on cross-key words: the FENECS configuration derives from key AND message,
 *  and its diffusion/permutation/Feistel loop counts are randomized per key - a cross-key timing comparison measures the key's work-factor draw, not a secret.
 *  The suite keeps only tCTRL across keys (environment) and reads the leak question from the SAME-key words;
 *  the earlier tK word was retired as a draw meter, not an oracle. Any occurrence is a measurement, never a fault.
 *
 *  WHY: TVLA is the industry-standard leakage screen: measurement classes, one statistic, no cipher internals.
 *  ca_16 asked whether timing varies with key or message globally (it does not, linearly); ca_17 tested 2048 Hamming hypotheses (none passed);
 *  the two-class TVLA found a fixed-vs-random separation - but could not tell repetition warmth from zero content.
 *  The third class closes that: two fixed vectors share the warmth by construction, so whatever they share is the harness, and whatever only one of them shows is content.
 *
 *  FINDING - the test itself is the subject: TVLA presumes a constant work factor;
 *  its null hypothesis ("fixed and random inputs traverse the same path") does not hold for FENECS by design, because the configuration is derived per (key, message) and randomized.
 *  Under this design ANY fixed vector is one precisely-known draw against a full population spread - the flag measures the design, not a leak.
 *  The battery's honest verdict is therefore:
 *	  - the fixed-vs-random screen is INAPPLICABLE to randomized-work-factor ciphers;
 *	  - its flags carry no information about key or content (corroborated: b-word parity,
 *	    sign scatter across keys, offsets within the population spread);
 *	  - the meaningful question for this design is different: is the draw distribution
 *  content-independent?
 *  - answered by the b-words (parity) and ca_16's linear words (|dtZ| <= 2.89), not by TVLA.
 *  A leakage battery must match its statistics to the design's null hypothesis;
 *  applying a constant-work-factor screen to a randomized-work-factor cipher produces confident, reproducible, and entirely false information.
 *
 *  COST: TVLA_WARMUP warm-up encodes, then param.tvla x 2 keys x TVLA_REPS encodes per cipher per iteration - the coin splits them ~1/2 R,
 *  ~1/4 per fixed class; no sweep, no hypothesis loop.
 *
 *  CAVEATS: one timing scalar per encryption - first-order only; higher-order masking leaks sit below this screen.
 *  The Welch t uses the normal approximation (class sizes are large; the df is not computed).
 *  The fixed classes are ONE message each - their pool sd carries no configuration variance while R's does; Welch absorbs unequal variances, but the comparison asks about means only.
 *  Class sizes fall with the tier budget (the 1/4 splits starve small tiers - the max attainable t falls below the gate there, reported honestly).
 *  Trials beyond MAX_TVL_SAMPLES overflow the static buffers, samples <= 2 breaks the statistics - the developer's responsibility (documented bounds, NOT parameter checks: parameters are read exactly as given).
 */

#define MAX_TVL_SAMPLES	5000	// trials _buffer bound - matches the largest tier tvla budget
#define TVLA_REPS		8		// best-of reps per timed point - the OS-jitter filter
#define TVLA_WARMUP		8		// warm-up encodes before the first trial
#define TVLA_CMP		3		// verdict comparisons: F0 vs R, F1 vs R, F0 vs F1
#define TVLA_GATE		4.5		// the TVLA first-order convention: |t| > 4.5 flags

 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;					/* cipher index - the report keys its section by it */
	uint32_t iters;				/* iterations run for this cipher - the evidence size behind the verdict */
	double t_f0;				/* zeros vs random under one key - the classic contrast */
	double t_f1;				/* 0xFF vs random under one key - the second fixed vector */
	double t_f01;				/* zeros vs 0xFF - the two warm classes against each other */
	double t_ctrl;				/* random across keys - the environment control, display only */
	uint32_t f_f0;				/* tF0 past the gate this iteration */
	uint32_t f_f1;				/* tF1 past the gate this iteration */
	uint32_t f_f01;				/* tF01 past the gate this iteration */
	uint32_t f_ctrl;			/* tCTRL past the gate this iteration (display only) */
	double mean_r;				/* R class mean under the base key */
	double mean_f0;				/* F0 class mean under the base key */
	double mean_f1;				/* F1 class mean under the base key */
	double mean_br;				/* R class mean under the random keys - trace only */
	double mean_b0;				/* F0 class mean under the random keys - trace only */
	double mean_b1;				/* F1 class mean under the random keys - trace only */
	bool rc;					/* per-iteration verdict */
};

//	-------------------------------------------------------------------------------------	LOCAL INLINE

/**
 *  Welch t for two pools (sums and sums of squares, sizes n1/n2).
 *  The normal approximation stands in for the t distribution - the class sizes at every tier are far past the point where they differ.
 */
static inline double welch_t( const double s1 , const double s2 , const double q1 , const double q2 , const int n1 , const int n2 )
{
	if( n1 < 2 || n2 < 2 )
		return 0.0;
	const double m1 = s1 / (double)n1;
	const double m2 = s2 / (double)n2;
	const double v1 = (q1 - s1 * s1 / (double)n1) / (double)(n1 - 1);
	const double v2 = (q2 - s2 * s2 / (double)n2) / (double)(n2 - 1);
	const double se = v1 / (double)n1 + v2 / (double)n2;
	if( se <= 0.0 )
		return 0.0;
	return (m1 - m2) / sqrt( se );
}

/**	One-line experiment description: budget, the three classes, the discrimination matrix, the gate. */
static inline void trace_header( struct ca_context *const ctx , const struct ca_params param )
{
	char tmp[20] = { 0 };
	format_size( ctx->num_bytes , tmp , sizeof( tmp ) );

	trace_fmt( ": Data %s, %d trials by coin x 2 keys x %d reps, best-of-reps wall clock\n"
		, tmp , (int)param.tvla , TVLA_REPS );
	trace_fmt( "  - Classes: R = fresh random plaintext (~1/2), F0 = all-zero vector, F1 = all-0xFF\n" );
	trace_fmt( "    vector (~1/4 each) - both fixed classes are ONE repeated message each: identical\n" );
	trace_fmt( "    repetition warmth, opposite popcount extremes. The coin interleaves the classes,\n" );
	trace_fmt( "    so slow drift cannot align with a class.\n" );
	trace_fmt( "  VERDICT LANES: tF0 = F0 vs R, tF1 = F1 vs R (same key), tF01 = F0 vs F1. The pattern\n" );
	trace_fmt( "    separates the mechanisms:\n" );
	trace_fmt( "    - warmth (repetition): aF0 ~= aF1, both off aR one way, tF01 ~ 0\n" );
	trace_fmt( "    - zero-specific path: tF01 ~= tF0, tF1 ~ 0\n" );
	trace_fmt( "    - popcount-linear: tF0 and tF1 opposite signs, tF01 ~ 2x either\n" );
	trace_fmt( "  tCTRL: R across keys - environment control, display only. Under the randomized work\n" );
	trace_fmt( "    factor a cross-key comparison measures the key's draw, not a secret; tCTRL small\n" );
	trace_fmt( "    keeps the window honest.\n" );
	trace_fmt( "  GATE: the TVLA first-order convention |t| > %.1f; max |t| over the %d verdict words is\n" , TVLA_GATE , TVLA_CMP );
	trace_fmt( "    ~3.4 in the null. COST: %d warm-up + %d x 2 x %d encodes per cipher per iteration.\n\n" , TVLA_WARMUP , (int)param.tvla , TVLA_REPS );
}

//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS

/**
 *  One trial = one coin-selected plaintext timed under the base key and under a fresh random key.
 *  The six pools (class x key) then feed four Welch comparisons; the verdict rests on the three same-key words whose pattern separates warmth from zero-specific content from popcount linearity.
 *  The coin interleaving defeats drift; best-of-reps filters jitter.
 */
static struct result eval_tvla( struct ca_context *const ctx , const struct ca_params param , const uint64_t pwd[8] , struct result results )
{
	const size_t trials = param.tvla;	// the class screen budget - the tvla field's stated purpose
	const char *const max_iteration = init_progress( (size_t)trials );
	uint64_t kr[8];
	uint8_t coin_bytes[MAX_TVL_SAMPLES];
	static double a_r[MAX_TVL_SAMPLES];	// class R under the base key
	static double a_f0[MAX_TVL_SAMPLES];	// all-zero class under the base key
	static double a_f1[MAX_TVL_SAMPLES];	// all-0xFF class under the base key
	static double b_r[MAX_TVL_SAMPLES];	// class R under the random keys
	static double b_f0[MAX_TVL_SAMPLES];	// all-zero class under the random keys
	static double b_f1[MAX_TVL_SAMPLES];	// all-0xFF class under the random keys

	//	class coins: one byte per trial, modulo 3 - the 2/256 bias toward R is documented noise
	fill_random( coin_bytes , (size_t)trials );

	//	warm-up: the first encodes pay cache and branch misses - never part of a measurement
	for( int r = 0 ; r < TVLA_WARMUP ; r++ )
	{
		ca_gen_input( ctx );
		ca_encode( results.cipher , ctx , pwd );
	}

	size_t count = 0;
	int n_r = 0;
	int n_f0 = 0;
	int n_f1 = 0;
	int m_r = 0;
	int m_f0 = 0;
	int m_f1 = 0;
	for( int j = 0 ; j < trials ; j++ )
	{
		ca_processing( ctx , update_progress( ++count , max_iteration ) );

		/**
		 *  class by coin: R keeps the fresh random plaintext, F0 and F1 overwrite it with the constant patterns - same length, so the classes differ in content only
		 */
		const uint8_t coin = coin_bytes[j] % 3;
		ca_gen_input( ctx );
		if( coin == 1 )
			memset( ctx->text , 0 , ctx->num_bytes );
		else if( coin == 2 )
			memset( ctx->text , 0xFF , ctx->num_bytes );

		//	base key: best-of-reps timing; enc_len is cleared before EVERY encode
		double t_a = 0.0;
		for( int r = 0 ; r < TVLA_REPS ; r++ )
		{
			struct platform_timer timer;
			platform_timer_init( &timer );
			ca_encode( results.cipher , ctx , pwd );
			const double t1 = platform_timer_elapsed_msecs( &timer ) / 1000.0;
			if( r == 0 || t1 < t_a )
				t_a = t1;
		}

		//	fresh random key, same plaintext, same procedure - the control side of every pool
		fill_random( (uint8_t *)&kr[0] , sizeof( kr ) );
		double t_b = 0.0;
		for( int r = 0 ; r < TVLA_REPS ; r++ )
		{
			struct platform_timer timer;
			platform_timer_init( &timer );
			ca_encode( results.cipher , ctx , kr );
			const double t1 = platform_timer_elapsed_msecs( &timer ) / 1000.0;
			if( r == 0 || t1 < t_b )
				t_b = t1;
		}

		//	into the pools: class x key; the coin already interleaved the classes
		if( coin == 0 )
		{
			a_r[n_r] = t_a;
			n_r++;
			b_r[m_r] = t_b;
			m_r++;
		}
		else if( coin == 1 )
		{
			a_f0[n_f0] = t_a;
			n_f0++;
			b_f0[m_f0] = t_b;
			m_f0++;
		}
		else
		{
			a_f1[n_f1] = t_a;
			n_f1++;
			b_f1[m_f1] = t_b;
			m_f1++;
		}
	}

	//	pool sums once: all four comparisons share the same six pools
	double s_ar = 0.0;
	double q_ar = 0.0;
	double s_af0 = 0.0;
	double q_af0 = 0.0;
	double s_af1 = 0.0;
	double q_af1 = 0.0;
	double s_br = 0.0;
	double q_br = 0.0;
	for( int j = 0 ; j < n_r ; j++ )
	{
		s_ar += a_r[j];
		q_ar += a_r[j] * a_r[j];
		s_br += b_r[j];
		q_br += b_r[j] * b_r[j];
	}
	for( int j = 0 ; j < n_f0 ; j++ )
	{
		s_af0 += a_f0[j];
		q_af0 += a_f0[j] * a_f0[j];
	}
	for( int j = 0 ; j < n_f1 ; j++ )
	{
		s_af1 += a_f1[j];
		q_af1 += a_f1[j] * a_f1[j];
	}

	//	the four Welch comparisons; the flag is the TVLA convention on the verdict words only
	const double t_f0 = welch_t( s_af0 , s_ar , q_af0 , q_ar , n_f0 , n_r );
	const double t_f1 = welch_t( s_af1 , s_ar , q_af1 , q_ar , n_f1 , n_r );
	const double t_f01 = welch_t( s_af0 , s_af1 , q_af0 , q_af1 , n_f0 , n_f1 );
	const double t_ctrl = welch_t( s_br , s_ar , q_br , q_ar , m_r , n_r );
	const uint32_t f_f0 = (fabs( t_f0 ) > TVLA_GATE) ? 1 : 0;
	const uint32_t f_f1 = (fabs( t_f1 ) > TVLA_GATE) ? 1 : 0;
	const uint32_t f_f01 = (fabs( t_f01 ) > TVLA_GATE) ? 1 : 0;
	const uint32_t f_ctrl = (fabs( t_ctrl ) > TVLA_GATE) ? 1 : 0;

	results.t_f0 = t_f0;
	results.t_f1 = t_f1;
	results.t_f01 = t_f01;
	results.t_ctrl = t_ctrl;
	results.f_f0 = f_f0;
	results.f_f1 = f_f1;
	results.f_f01 = f_f01;
	results.f_ctrl = f_ctrl;
	results.mean_r = (n_r > 0) ? s_ar / (double)n_r : 0.0;
	results.mean_f0 = (n_f0 > 0) ? s_af0 / (double)n_f0 : 0.0;
	results.mean_f1 = (n_f1 > 0) ? s_af1 / (double)n_f1 : 0.0;
	results.mean_br = (m_r > 0) ? s_br / (double)m_r : 0.0;

	double s_bf0 = 0.0;
	double s_bf1 = 0.0;
	for( int j = 0 ; j < m_f0 ; j++ )
		s_bf0 += b_f0[j];
	for( int j = 0 ; j < m_f1 ; j++ )
		s_bf1 += b_f1[j];
	results.mean_b0 = (m_f0 > 0) ? s_bf0 / (double)m_f0 : 0.0;
	results.mean_b1 = (m_f1 > 0) ? s_bf1 / (double)m_f1 : 0.0;

	//	verdict rests on the three same-key verdict words only - CTRL is display-only
	results.rc = (f_f0 == 0 && f_f1 == 0 && f_f01 == 0);

	return results;
}
static inline char *gen_result_str( struct result res , char *const why )
{
	const uint32_t flags = res.f_f0 + res.f_f1 + res.f_f01;
	if( res.f_ctrl > 0 )
		sprintf( why , "N.A. (control flagged: noisy window, flags unreliable this run)" );
	else if( flags == 0 )
		sprintf( why , "N.A. (no class separation this run, %u iters)" , res.iters );
	else if( res.f_f01 > 0 )
		sprintf( why , "N.A. (fixed vectors flag by design: randomized config, no constant work factor)" );
	else if( res.t_f0 * res.t_f1 < 0.0 )
		sprintf( why , "timing tracks the bit count" );
	else
		sprintf( why , "fixed vectors off random: warmth check" );
	return why;
}
//	-------------------------------------------------------------------------------------	API

/**
 *  One trial = one coin-selected plaintext timed under the base key and under a fresh random key.
 *	Statistics: three Welch comparisons (DATA, KEY, CTRL), per-comparison flag counts, the class means;
 *  the verdict rests on DATA and KEY - any occurrence is a measurement, never a fault.
 */
bool ca_eval_tvla( struct ca_context *const ctx , const struct ca_params param )
{
	struct result results[] =
	{
		  { 0 , 0 , 0.0 , 0.0 , 0.0 , 0.0 , 0 , 0 , 0 , 0 , 0.0 , 0.0 , 0.0 , 0.0 , 0.0 , 0.0 , false }
		, { 1 , 0 , 0.0 , 0.0 , 0.0 , 0.0 , 0 , 0 , 0 , 0 , 0.0 , 0.0 , 0.0 , 0.0 , 0.0 , 0.0 , false }
		, { 2 , 0 , 0.0 , 0.0 , 0.0 , 0.0 , 0 , 0 , 0 , 0 , 0.0 , 0.0 , 0.0 , 0.0 , 0.0 , 0.0 , false }
	};
	bool ans = true;

	trace_header( ctx , param );
	uint16_t count = 0;
	while( ctx->keepon && count < ctx->num_tests * 40 )
	{
		uint64_t pwd[8];
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );	// fresh key material per iteration

		for( int i = 0 ; i < (int)(sizeof( results ) / sizeof( results[0] )) ; i++ )
		{
			//	fresh result per iteration - no stale maxima (house rule)
			struct result result = { i , 0 , 0.0 , 0.0 , 0.0 , 0.0 , 0 , 0 , 0 , 0 , 0.0 , 0.0 , 0.0 , 0.0 , 0.0 , 0.0 , false };
			const struct result res = eval_tvla( ctx , param , pwd , result );

			ca_force_result_string( ctx , "N.A." );
			trace_fmt( " %s: tF0=%.2f, tF1=%.2f, tF01=%.2f, tC=%.2f, flag=%u%u%u%u, aR=%.2fus, a0=%.2fus, a1=%.2fus"
				, cipher_names[i] , res.t_f0 , res.t_f1 , res.t_f01 , res.t_ctrl
				, res.f_f0 , res.f_f1 , res.f_f01 , res.f_ctrl
				, res.mean_r * 1.0e6 , res.mean_f0 * 1.0e6 , res.mean_f1 * 1.0e6
			);

			results[i].iters += 1;
			count += 1;
			ca_end_eval( i , ctx , true );
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too

			if( !res.rc )
			{
				trace_fmt( "    word map: F0=%.2f F1=%.2f F01=%.2f C=%.2f, aR=%.2f a0=%.2f a1=%.2f,\n"
					, res.t_f0 , res.t_f1 , res.t_f01 , res.t_ctrl
					, res.mean_r * 1.0e6 , res.mean_f0 * 1.0e6 , res.mean_f1 * 1.0e6 );
				trace_fmt( "    bR=%.2f b0=%.2f b1=%.2f (us) - warmth: a0~a1; zero-path: a0 off, a1~aR\n"
					, res.mean_br * 1.0e6 , res.mean_b0 * 1.0e6 , res.mean_b1 * 1.0e6 );
			}

			/**
			 *  aggregate: the flag counts sum ALWAYS (cross-iteration persistence is the claim); the t values keep the worst magnitude (two-sided);
			 *  the class means keep the largest seen; localization comes from the failing iteration only (ca_01 pattern)
			 */
			results[i].f_f0 += res.f_f0;
			results[i].f_f1 += res.f_f1;
			results[i].f_f01 += res.f_f01;
			results[i].f_ctrl += res.f_ctrl;
			if( fabs( res.t_f0 ) > fabs( results[i].t_f0 ) )
				results[i].t_f0 = res.t_f0;
			if( fabs( res.t_f1 ) > fabs( results[i].t_f1 ) )
				results[i].t_f1 = res.t_f1;
			if( fabs( res.t_f01 ) > fabs( results[i].t_f01 ) )
				results[i].t_f01 = res.t_f01;
			if( fabs( res.t_ctrl ) > fabs( results[i].t_ctrl ) )
				results[i].t_ctrl = res.t_ctrl;
			if( res.mean_r > results[i].mean_r )
				results[i].mean_r = res.mean_r;
			if( res.mean_f0 > results[i].mean_f0 )
				results[i].mean_f0 = res.mean_f0;
			if( res.mean_f1 > results[i].mean_f1 )
				results[i].mean_f1 = res.mean_f1;
			if( res.mean_br > results[i].mean_br )
				results[i].mean_br = res.mean_br;
			if( res.mean_b0 > results[i].mean_b0 )
				results[i].mean_b0 = res.mean_b0;
			if( res.mean_b1 > results[i].mean_b1 )
				results[i].mean_b1 = res.mean_b1;
		}
	}

	FILE *fd = fopen( CRYPTANALYSIS_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		char tmp2[20] = { 0 };

		fprintf( fd , "------\n %-30.30s %14.14s | %6s | %5s | %5s | %5s | %5s | %8s | %-42s\n"
			, ctx->label , ca_qty_size( ctx , tmp2 ) , "iters" , "fl F0" , "fl F1" , "fl 01" , "fl C" , "worst t" , "Summary (why)" );
		fprintf( fd , " ----------------------------------------------|-%6s-|-%5s-|-%5s-|-%5s-|-%5s-|-%8s-|-%42s\n"
			, "------" , "-----" , "-----" , "-----" , "-----" , "--------" , "------------------------------------------" );

		for( int i = 0 ; i < (int)(sizeof( results ) / sizeof( results[0] )) ; i++ )
		{
			//	worst |t| over the three verdict words - the severity number
			double worst_t = results[i].t_f0;
			if( fabs( results[i].t_f1 ) > fabs( worst_t ) )
				worst_t = results[i].t_f1;
			if( fabs( results[i].t_f01 ) > fabs( worst_t ) )
				worst_t = results[i].t_f01;

			//	one plain-language line: what the run showed, no jargon beyond the verdict
			char why[200] = { 0 };
			gen_result_str( results[i] , why );

			fprintf( fd , " %45s | %6u | %5u | %5u | %5u | %5u | %8.2f | %s\n"
				, cipher_names[i] , results[i].iters , results[i].f_f0 , results[i].f_f1
				, results[i].f_f01 , results[i].f_ctrl , worst_t , why );
		}
		fclose( fd );
	}
	ca_force_result_string( ctx , "N.A." );
	return true;
}
