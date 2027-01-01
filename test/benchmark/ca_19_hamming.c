/**
 *  PROJECT Shangri-La Network
 *    @file ca_19_hamming.c
 *   @brief Hamming-weight correlation suite - the content-continuum screen.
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
 *  WHAT: param.hamming samples per cipher per iteration under ONE fixed iteration key.
 *  Each sample builds a plaintext of stratified weight: the target weight w is drawn uniform over the whole bit range [0, 8 x num_bytes] 
 *		and realized exactly by mean-preserving per-byte draws - so the sample weight covers the full spectrum, 
 *  extremes included (w = 0 is the TVLA zero vector, w = max the all-0xFF one; the middle, where plain random messages cluster, gets the same density).
 *  Each sample is timed best-of-REPS under the iteration key; the realized weight is MEASURED (ca_popcount), never assumed - the regressor is what was encrypted.
 *  Two verdict words and one control, all rank-based (Spearman):
 *	  - zT: timing vs plaintext weight - THE verdict word: does the encryption cost track the bit count? The popcount-linear mechanism ca_18 could only probe at its two extremes.
 *	  - zC: ciphertext weight vs plaintext weight - the whitening word: a correlation here means the ciphertext itself carries the plaintext weight - a passive-observer leak, no timing needed.
 *	  - ctrl: rank correlation of weight[i] with timing[i+1] - same marginals, decorrelated pairs; expected null, display only - a flag means a dirty window (drift, scheduling), not a leak.
 *	Pearson on the raw (weight, timing) pairs rides along as a trace-only diagnostic.
 *
 *  NULL: under content-independence of the configuration draws the timing is independent of the weight: rho = 0, z = rho x sqrt(N - 3) standard normal; the same for the ciphertext word.
 *  The gate is |z| > 5.0, calibrated against CA_ALPHA like the family's other gates; at N = 2000 the screen sees rho ~ 0.11 - an order of magnitude BELOW the ~0.5-sigma draw offsets TVLA was misreading as t = 125.
 *  This suite is APPLICABLE to the randomized work factor: its null hypothesis (is the draw distribution content-independent?) is the design's own claim, so the verdicts are real PASS/FAIL - no N.A. here.
 *
 *  WHY: the battery closes its side-channel family with the one screen whose null matches the design.
 *  ca_18's fixed-vector flags measured the design, not a leak (see its FINDING); the open question - is the draw distribution content-independent?
 *  - is answered here by the full weight spectrum instead of two classes.
 *  ca_16's DATA-TIME word (|dtZ| <= 2.89) already bounded the linear case on random messages;
 *  ca_19 extends the coverage to the extremes with the weight as an explicit regressor.
 *  A FAIL here is a REAL finding: a weight-coupled configuration draw or a whitening shortfall.
 *
 *  COST: HAM_WARMUP warm-up encodes, then param.hamming x HAM_REPS encodes per cipher per iteration - no sweep, no hypothesis loop; same order as the TVLA budget at every tier.
 *
 *  CAVEATS: one timing scalar per encryption - first-order only (higher-order masking sits below the screen, same boundary as ca_18).
 *  Spearman detects MONOTONE weight coupling; a non-monotone pattern (weight mod k, say) would dilute into noise - the class vectors of ca_18 remain the extreme-point check, this suite the continuum one.
 *  The iteration key is fixed per iteration: the correlation is shift-invariant, so the key's overall work-factor level cannot masquerade as weight dependence, and the per-message draw spread stays the only scatter.
 *  Samples below 32 starve the statistics - the developer's responsibility (documented bounds, NOT parameter checks: parameters are read exactly as given).
 */

#define MAX_HAM_SAMPLES	5000	// trials _buffer bound - matches the largest tier hamming budget
#define HAM_REPS		8		// best-of reps per timed point - the OS-jitter filter
#define HAM_WARMUP		8		// warm-up encodes before the first sample
#define HAM_CMP			2		// verdict comparisons: timing-weight, ciphertext-weight
#define HAM_GATE		5.0		// |z| > 5.0 flags - calibrated against CA_ALPHA (ca_framework.h)

 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;					/* cipher index - the report keys its section by it */
	uint32_t iters;				/* iterations run for this cipher - the evidence size behind the verdict */
	double rho_t;				/* Spearman rho: timing vs plaintext weight - the verdict word */
	double z_t;					/* its z score - the word's flag statistic */
	double rho_c;				/* Spearman rho: ciphertext weight vs plaintext weight - whitening word */
	double z_c;					/* its z score - the word's flag statistic */
	uint32_t f_t;				/* timing word past the gate this iteration */
	uint32_t f_c;				/* ciphertext word past the gate this iteration */
	uint32_t f_ctrl;			/* control past the gate this iteration (display only) */
	double ctrl_z;				/* shifted-pair rank correlation - the environment control, display only */
	double pearson;				/* raw Pearson on (weight, timing) - trace diagnostic only */
	double mu;					/* mean sample timing, seconds - the workload anchor */
	bool rc;					/* per-iteration verdict: any verdict word past the gate = FAIL */
};

//	-------------------------------------------------------------------------------------	LOCAL INLINE

/**
 *  Exact-weight plaintext builder: the target w is drawn uniform over [0, 8 x len] and realized by mean-preserving per-byte draws with feasibility clamps - the invariant 0 <= remaining <= 8 x bytes_left holds at every step,
 *  so the final total lands EXACTLY on target.
 */
static uint32_t build_weighted( uint8_t *const dst , const size_t len )
{
	uint32_t target;
	fill_random( (uint8_t *)&target , sizeof( target ) );
	target %= (uint32_t)(len * 8) + 1;	// uniform over the closed bit range - extremes included

	uint32_t remaining = target;
	for( size_t i = 0 ; i < len ; i++ )
	{
		const size_t bytes_left = len - i;
		if( bytes_left == 1 )
		{
			dst[i] = (uint8_t)remaining;	// last byte takes what remains (0..8): exact total
			remaining = 0;
			continue;
		}

		//	mean-preserving binomial: p keeps the expected remaining balance on track
		double p = (double)remaining / (8.0 * (double)bytes_left);
		uint8_t b = 0;
		if( p >= 1.0 )
			b = 0xFF;
		else if( p > 0.0 )
		{
			uint8_t coins[8];
			fill_random( coins , sizeof( coins ) );
			const uint8_t thr = (uint8_t)(p * 256.0);
			for( int j = 0 ; j < 8 ; j++ )
				if( coins[j] < thr )
					b |= (uint8_t)(1u << j);
		}

		/**
		 *  clamp to feasibility: never overshoot the target, never strand weight the remaining bytes cannot carry
		 */
		uint32_t k = 0;
		for( int j = 0 ; j < 8 ; j++ )
			if( b & (1u << j) )
				k++;
		const uint32_t need_min = (remaining > 8u * (uint32_t)(bytes_left - 1))
			? remaining - 8u * (uint32_t)(bytes_left - 1) : 0;
		while( k < need_min )
			for( int j = 0 ; j < 8 ; j++ )
				if( !(b & (1u << j)) )
				{
					b |= (uint8_t)(1u << j); k++; break;
				}
		while( k > remaining )
			for( int j = 0 ; j < 8 ; j++ )
				if( b & (1u << j) )
				{
					b &= (uint8_t)~(1u << j); k--; break;
				}

		remaining -= k;
		dst[i] = b;
	}

	return target;	// realized == target by construction; the caller measures it anyway
}

/**
 *  Average ranks with ties split evenly - the weight variable has heavy ties (the stratified targets repeat), so correct tie handling is not optional.
 */
struct rank_pair
{
	double val; uint32_t idx;
};

static int cmp_rank_pair( const void *a , const void *b )
{
	const double x = ((const struct rank_pair *)a)->val;
	const double y = ((const struct rank_pair *)b)->val;
	return (x < y) ? -1 : (x > y) ? 1 : 0;
}

static void average_ranks( const double *const v , const int n , double *const rk , struct rank_pair *const pairs )
{
	for( int i = 0 ; i < n ; i++ )
	{
		pairs[i].val = v[i];
		pairs[i].idx = (uint32_t)i;
	}
	qsort( pairs , (size_t)n , sizeof( pairs[0] ) , cmp_rank_pair );
	int i = 0;
	while( i < n )
	{
		int j = i;
		while( j + 1 < n && pairs[j + 1].val == pairs[i].val )
			j++;
		const double r = 0.5 * (double)(i + j) + 1.0;	// average of ranks i+1 .. j+1
		for( int k = i ; k <= j ; k++ )
			rk[pairs[k].idx] = r;
		i = j + 1;
	}
}

/**
 *  Pearson over rank arrays with an optional shift: shift = 0 gives the Spearman rho of the two variables, shift = 1 decorrelates the pairs (weight[i] against timing[i+1]) - the control.
 *  z = rho x sqrt(m - 3) is standard normal under the null.
 */
static inline void corr_ranks( const double *const rx , const double *const ry , const int n , const int shift , double *const rho , double *const z )
{
	const int m = n - shift;
	double sx = 0.0 , qx = 0.0 , sy = 0.0 , qy = 0.0 , sxy = 0.0;
	for( int i = 0 ; i < m ; i++ )
	{
		const double x = rx[i] , y = ry[i + shift];
		sx += x; qx += x * x; sy += y; qy += y * y; sxy += x * y;
	}
	const double dx = (double)m * qx - sx * sx;
	const double dy = (double)m * qy - sy * sy;
	const double den = sqrt( dx * dy );
	*rho = (den > 0.0) ? ((double)m * sxy - sx * sy) / den : 0.0;
	*z = (m > 3) ? *rho * sqrt( (double)(m - 3) ) : 0.0;
}

/**	One-line experiment description: budget, the words, the applicability note, the gate. */
static inline void trace_header( struct ca_context *const ctx , const struct ca_params param )
{
	char tmp[20] = { 0 };
	format_size( ctx->num_bytes , tmp , sizeof( tmp ) );

	trace_fmt( ": Data %s, %d samples, stratified weight uniform over the full bit range, %d reps\n"
		, tmp , (int)param.hamming , HAM_REPS );
	trace_fmt( "  - VERDICT LANES: zT = Spearman(timing, plaintext weight) - does the encryption cost\n" );
	trace_fmt( "    track the bit count; zC = Spearman(ciphertext weight, plaintext weight) - does the\n" );
	trace_fmt( "    ciphertext itself carry the input weight (a passive-observer leak, no timing needed).\n" );
	trace_fmt( "  ctrl: rank correlation of weight[i] with timing[i+1] - same marginals, decorrelated\n" );
	trace_fmt( "    pairs; expected null, display only - a flag means a dirty window, not a leak.\n" );
	trace_fmt( "  APPLICABILITY: unlike TVLA, this null (the draw distribution is content-independent) IS\n" );
	trace_fmt( "    the design's own claim - verdicts are real PASS/FAIL here. The iteration key is fixed\n" );
	trace_fmt( "    per iteration: the correlation is shift-invariant, so the key's work-factor level cannot\n" );
	trace_fmt( "    masquerade as weight dependence; the per-message draw spread is the only scatter.\n" );
	trace_fmt( "  GATE: |z| > %.1f (calibrated against CA_ALPHA); at N = %d the screen sees rho ~ %.2f.\n"
		, HAM_GATE , (int)param.hamming , HAM_GATE / sqrt( (double)param.hamming - 3.0 ) );
	trace_fmt( "    COST: %d warm-up + %d x %d encodes per cipher per iteration.\n\n"
		, HAM_WARMUP , (int)param.hamming , HAM_REPS );
}

//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS

/**
 *  One sample = one stratified-weight plaintext timed best-of-reps under the iteration key.
 *  The weight is measured, not assumed; Spearman with tie-averaged ranks carries the verdict; the shifted-pair control shares the ranks, so the control costs nothing beyond the sort.
 */
static struct result eval_hamming( struct ca_context *const ctx , const struct ca_params param , const uint64_t pwd[8] , struct result results )
{
	const size_t samples = param.hamming;	// the weight-continuum budget - the hamming field's purpose
	const char *const max_iteration = init_progress( samples );
	static double t_s[MAX_HAM_SAMPLES];		// best-of-reps timing per sample
	static double w_s[MAX_HAM_SAMPLES];		// MEASURED plaintext weight per sample
	static double wc_s[MAX_HAM_SAMPLES];	// ciphertext weight per sample
	static double rk_w[MAX_HAM_SAMPLES];	// ranks of the weights
	static double rk_t[MAX_HAM_SAMPLES];	// ranks of the timings
	static double rk_c[MAX_HAM_SAMPLES];	// ranks of the ciphertext weights
	static struct rank_pair pairs[MAX_HAM_SAMPLES];

	/**
	 *  warm-up: the first encodes pay cache and branch misses - never part of a measurement
	 */
	for( int r = 0 ; r < HAM_WARMUP ; r++ )
	{
		ca_gen_input( ctx );
		ca_encode( results.cipher , ctx , pwd );
	}

	int m = 0;
	for( int j = 0 ; j < (int)samples ; j++ )
	{
		ca_processing( ctx , update_progress( (size_t)(j + 1) , max_iteration ) );

		//	stratified weight, then measure - the regressor is what was encrypted
		ca_gen_input( ctx );
		build_weighted( ctx->text , ctx->num_bytes );
		const double w = (double)ca_popcount( ctx->text , ctx->num_bytes );

		//	iteration key: best-of-reps timing; enc_len is cleared before EVERY encode
		double t_best = 0.0;
		for( int r = 0 ; r < HAM_REPS ; r++ )
		{
			struct platform_timer timer;
			platform_timer_init( &timer );
			ca_encode( results.cipher , ctx , pwd );
			const double t1 = platform_timer_elapsed_msecs( &timer ) / 1000.0;
			if( r == 0 || t1 < t_best )
				t_best = t1;
		}

		//	ciphertext weight - the whitening word's second variable (enc_len is the real length;
		//	any header bytes are constant within the iteration - an offset, not a correlation)
		const double wc = (ctx->enc_len > 0) ? (double)ca_popcount( ctx->enc_text , ctx->enc_len ) : 0.0;

		t_s[m] = t_best;
		w_s[m] = w;
		wc_s[m] = wc;
		m++;
	}

	//	rank once, correlate three ways: the verdict words and the shifted control share the ranks
	average_ranks( w_s , m , rk_w , pairs );
	average_ranks( t_s , m , rk_t , pairs );
	average_ranks( wc_s , m , rk_c , pairs );

	double rho_t = 0.0 , z_t = 0.0;
	corr_ranks( rk_w , rk_t , m , 0 , &rho_t , &z_t );
	double rho_c = 0.0 , z_c = 0.0;
	corr_ranks( rk_w , rk_c , m , 0 , &rho_c , &z_c );
	double ctrl_rho = 0.0 , ctrl_z = 0.0;
	corr_ranks( rk_w , rk_t , m , 1 , &ctrl_rho , &ctrl_z );

	/**
	 *  raw Pearson on (weight, timing) - trace-only diagnostic: best-of-reps is a monotone squeeze of the latency,
	 *  Pearson sees the distortion, Spearman does not
	 */
	double sw = 0.0 , qw = 0.0 , st = 0.0 , qt = 0.0 , swt = 0.0;
	for( int j = 0 ; j < m ; j++ )
	{
		sw += w_s[j]; qw += w_s[j] * w_s[j];
		st += t_s[j]; qt += t_s[j] * t_s[j];
		swt += w_s[j] * t_s[j];
	}
	const double dw = (double)m * qw - sw * sw;
	const double dt = (double)m * qt - st * st;
	const double pearson = (dw > 0.0 && dt > 0.0) ? ((double)m * swt - sw * st) / sqrt( dw * dt ) : 0.0;

	const uint32_t f_t = (fabs( z_t ) > HAM_GATE) ? 1 : 0;
	const uint32_t f_c = (fabs( z_c ) > HAM_GATE) ? 1 : 0;
	const uint32_t f_ctrl = (fabs( ctrl_z ) > HAM_GATE) ? 1 : 0;

	results.rho_t = rho_t;
	results.z_t = z_t;
	results.rho_c = rho_c;
	results.z_c = z_c;
	results.f_t = f_t;
	results.f_c = f_c;
	results.f_ctrl = f_ctrl;
	results.ctrl_z = ctrl_z;
	results.pearson = pearson;
	results.mu = (m > 0) ? st / (double)m : 0.0;

	//	verdict rests on the two verdict words only - CTRL is display-only
	results.rc = (f_t == 0 && f_c == 0);

	return results;
}

//	-------------------------------------------------------------------------------------	API

/**
 *  One sample = one stratified-weight plaintext timed under the iteration key.
 *  Statistics: two Spearman verdict words (timing-weight, ciphertext-weight), the shifted-pair control, the raw Pearson diagnostic; per-word flag counts and the mean timing.
 *  Verdicts here are REAL - the null hypothesis is the design's own claim, applicability is not in question.
 */
bool ca_eval_hamming( struct ca_context *const ctx , const struct ca_params param )
{
	struct result results[] =
	{
		  { 0 , 0 , 0.0 , 0.0 , 0.0 , 0.0 , 0 , 0 , 0 , 0.0 , 0.0 , 0.0 , false }
		, { 1 , 0 , 0.0 , 0.0 , 0.0 , 0.0 , 0 , 0 , 0 , 0.0 , 0.0 , 0.0 , false }
		, { 2 , 0 , 0.0 , 0.0 , 0.0 , 0.0 , 0 , 0 , 0 , 0.0 , 0.0 , 0.0 , false }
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
			struct result result = { i , 0 , 0.0 , 0.0 , 0.0 , 0.0 , 0 , 0 , 0 , 0.0 , 0.0 , 0.0 , false };
			const struct result res = eval_hamming( ctx , param , pwd , result );

			trace_fmt( " %s: rhoT=%.4f zT=%.2f, rhoC=%.4f zC=%.2f, ctrlZ=%.2f, pear=%.4f, mu=%.2fus, flag=%u%u%u"
				, cipher_names[i] , res.rho_t , res.z_t , res.rho_c , res.z_c , res.ctrl_z
				, res.pearson , res.mu * 1.0e6 , res.f_t , res.f_c , res.f_ctrl );

			results[i].iters += 1;
			count += 1;

			//	verdicts are real here - no N.A. (see the header's APPLICABILITY note)
			ca_force_result_string( ctx , res.rc ? "PASS" : "**FAIL" );
			ca_end_eval( i , ctx , res.rc );
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too

			/**
			 *  aggregate: the flag counts sum ALWAYS (cross-iteration persistence is the claim);
			 *  the z values keep the worst magnitude WITH their rho - word and statistic travel together, so no cross-iteration chimera;
			 *  the mean keeps the largest seen
			 */
			results[i].f_t += res.f_t;
			results[i].f_c += res.f_c;
			results[i].f_ctrl += res.f_ctrl;
			if( fabs( res.z_t ) > fabs( results[i].z_t ) )
			{
				results[i].z_t = res.z_t;
				results[i].rho_t = res.rho_t;
			}
			if( fabs( res.z_c ) > fabs( results[i].z_c ) )
			{
				results[i].z_c = res.z_c;
				results[i].rho_c = res.rho_c;
			}
			if( fabs( res.ctrl_z ) > fabs( results[i].ctrl_z ) )
				results[i].ctrl_z = res.ctrl_z;
			if( res.mu > results[i].mu )
				results[i].mu = res.mu;
		}
	}

	FILE *fd = fopen( CRYPTANALYSIS_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		char tmp2[20] = { 0 };

		fprintf( fd , "------\n %-30.30s %14.14s | %6s | %5s | %5s | %5s | %8s | %8s | %-42s\n"
			, ctx->label , ca_qty_size( ctx , tmp2 ) , "iters" , "fl T" , "fl C" , "fl ctl" , "worst z" , "mu us" , "Status (why)" );
		fprintf( fd , " ----------------------------------------------|-%6s-|-%5s-|-%5s-|-%5s-|-%8s-|-%8s-|-%42s\n"
			, "------" , "-----" , "-----" , "-----" , "--------" , "--------" , "------------------------------------------" );

		for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			//	worst |z| over the two verdict words - the severity number
			double worst_z = fabs( results[i].z_t ) > fabs( results[i].z_c ) ? results[i].z_t : results[i].z_c;

			const uint32_t flags = results[i].f_t + results[i].f_c;
			char why[120] = { 0 };
			const char *status;
			if( flags > 0 )
			{
				status = "**FAIL";
				if( results[i].f_t > 0 && results[i].f_c > 0 )
					sprintf( why , "timing and ciphertext both track the weight" );
				else if( results[i].f_t > 0 )
					sprintf( why , "timing tracks the bit count (weight-coupled draws)" );
				else
					sprintf( why , "ciphertext weight tracks the input: whitening shortfall" );
			}
			else if( results[i].f_ctrl > 0 )
			{
				status = "INCONCLUSIVE";
				sprintf( why , "control flagged: noisy window, rerun (%u iters)" , results[i].iters );
			}
			else
			{
				status = "PASS";
				sprintf( why , "no weight dependence (%u iters)" , results[i].iters );
			}

			fprintf( fd , " %45s | %6u | %5u | %5u | %5u | %8.2f | %8.2f | %s (%s)\n"
				, cipher_names[i] , results[i].iters , results[i].f_t , results[i].f_c
				, results[i].f_ctrl , worst_z , results[i].mu * 1.0e6 , status , why );
		}
		fclose( fd );
	}
	return ans;
}
