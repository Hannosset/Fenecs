/**
 *  PROJECT Shangri-La Network
 *    @file ca_14_mask_recovery.c
 *   @brief Mask recovery suite (split-half linear approximation recovery).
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
 *	WHAT: extends the linear suite (ca_05) from measurement to RECOVERY.
 *  Two independent halves, each of lin_s known plaintext/ciphertext pairs (byte 0 of plaintext and ciphertext, the ca_05 coverage),
 *  collected under one password per iteration.
 *  STAGE A scans all 255 x 255 non-zero mask pairs (a, b) and keeps the pair with the largest |bias| - the candidate linear approximation <a, P> XOR <b, C> = parity.
 *  STAGE B collects a fresh, independent half of lin_s pairs (same password - the bias is a property of the fixed permutation) and re-measures ONLY the candidate.
 *  A real approximation reproduces on fresh data; a stage-A noise maximum does not, because selection on stage A cannot bias stage B.
 *
 *	SIGNALS (one-sided):
 *	  - RECOVERY: holdout |z| > 5.6. One candidate, fresh data - no multiplicity, so the gate is very conservative (null P ~ 2.2e-8 per cipher per iteration).
 *  The count IS the test; any occurrence is a measurement, never a fault.
 *	  - ABOVE (diagnostic): stage-A pairs above the 5.6-sigma stage gate - the pre-selection excess; under the null it stays 0.
 *	  - HOLD Z (display only): the holdout z of every iteration's candidate; the report column carries the worst |z| across iterations,
 *  so a clean run scatters like ca_12's z-columns - the pulse that separates a live harness from a dead one.
 *
 *  WHY: a confirmed (a, b) with a reproducible bias IS the exploitable linear approximation - the artifact a real linear attack starts from.
 *  Recovering the pair is within the encrypt-only API; recovering KEY BITS from it is not: that needs the one-round characteristic and the key schedule,
 *  which the black-box API does not expose.
 *  Honest scope: this suite recovers the approximation and hands the pair to the analyst.
 *  Cross-iteration recurrence of the SAME pair across report sections is the key-independence check - a key-dependent bias dies with its password, a structural one does not.
 *
 *  NULL: stage-A max |bias| over 65025 correlated pairs sits near 4.0-4.9 sigma (the ca_05 caveat - the effective independent test count is closer to N than to 65025), so the 5.6-sigma stage gate never false-fails.
 *  The holdout z is EXACTLY N(0,1) under the null - the one linear-side statistic with an exact, multiplicity-free null.
 *
 *  COST: 2 x lin_s encryptions per cipher per iteration (twice ca_05) plus the same 65025 x lin_s scan ca_05 runs.
 *  The scan is the cost; the holdout adds one pair count.
 *  If the scan ever feels slow, the ca_05 perf note's joint-histogram trick (or a Walsh-Hadamard pass over it) collapses it ~3.5x - noted, not implemented.
 *
 *  CAVEATS: masks act on byte 0 of plaintext and ciphertext only - one word for a Feistel split;
 *  a biased path in the other half is invisible (the ca_05 caveat, unchanged).
 *  lin_s is read as given (deontology): lin_s == 0 degenerates (division by zero) and values above MAX_LIN_SAMPLES overflow the static buffers - developer responsibility, not the application's.
 *  Stage A and stage B share the password by design (the bias tested is the fixed permutation's); the holdout's independence is over plaintexts, not keys.
 *  Cross- iteration key independence comes from the fresh password per iteration.
 */

#define MAX_LIN_SAMPLES	8192

 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;
	double max_corr;	/* stage A: worst |bias| over all mask pairs */
	double gate;		/* 5.6 * stage-A sigma */
	uint32_t above;		/* stage-A pairs above the gate (diagnostic) */
	int mask_a;			/* recovered input mask (stage-A argmax); -1 = none */
	int mask_b;			/* recovered output mask */
	double hold_corr;	/* holdout bias of the candidate */
	double z_hold;		/* holdout z - the recovery statistic */
	uint32_t n_recover;	/* 1 when the holdout confirmed the candidate */
	bool rc;			/* per-iteration verdict: no confirmed recovery */
};

//	-------------------------------------------------------------------------------------	LOCAL INLINE
/**	One-line experiment description for the trace: parameters and both gates. */
static inline void trace_header( struct ca_context *const ctx , const struct ca_params param )
{
	char tmp[20] = { 0 };
	format_size( ctx->num_bytes , tmp , sizeof( tmp ) );
	trace_fmt( ": Data %s, 2 x %d pairs split-half, 255 x 255 mask pairs,\n"
		"  gate 5.6 sigma (both stages)\n" , tmp , param.lin_s );
	trace_fmt( "  Stage A: argmax |bias| over all mask pairs; stage B: fresh pairs, same password - the\n" );
	trace_fmt( "  candidate re-measured. Recovery = holdout |z| > 5.6: one candidate, fresh data, no\n" );
	trace_fmt( "  multiplicity - selection on stage A cannot bias stage B, so the holdout z is exactly N(0,1).\n" );
	trace_fmt( "  Scope: byte 0 of plaintext and ciphertext (ca_05 coverage). Key bits are out of the\n" );
	trace_fmt( "  encrypt-only API's reach - this recovers the approximation, not the key.\n\n" );
}

//	-------------------------------------------------------------------------------------	LOCAL VARIABLES
/**
 *  Parity table for all 255 non-zero byte masks (mask 0 excluded: a zero mask trivially biases nothing - the degenerate constant approximation).
 *  Filled once at suite start.
 */
static uint8_t par[256];

//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
/**
 * What: one iteration's recovery for one cipher - collects the stage-A half (lin_s pairs of plaintext/ciphertext byte 0), 
 *		scans all 255 x 255 mask pairs for the argmax |bias|, then collects the stage-B half (fresh lin_s pairs, same password) and re-measures ONLY the candidate.
 *  Returns a fresh struct result by value: stage statistics, the candidate mask pair, its holdout bias and z, and the verdict (no confirmed recovery).
 *  No state survives into the next iteration.
 * Why: the split-half is what makes recovery honest - the holdout bias is a fresh measurement of the same fixed permutation, independent of the selection;
 *  a noise argmax from 65025 correlated stage-A pairs has exactly N(0,1) holdout z and dies, a real approximation reproduces.
 */
static struct result eval_mask_recovery( struct ca_context *const ctx , const struct ca_params param , const uint64_t pwd[8] , struct result results )
{
	uint8_t msg_p0[MAX_LIN_SAMPLES] = { 0 };	/* plaintext byte 0 per sample, stage A then reused for stage B */
	uint8_t msg_c0[MAX_LIN_SAMPLES] = { 0 };	/* ciphertext byte 0 per sample */

	const char *const max_iteration = init_progress( param.lin_s * 2 );
	size_t count = 0;

	//	Stage A - the first half
	for( int i = 0 ; i < param.lin_s ; i++ )
	{
		ca_gen_input( ctx );
		ca_encode( results.cipher , ctx , pwd );
		msg_p0[i] = ctx->text[0];
		msg_c0[i] = ctx->enc_text[0];

		ca_processing( ctx , update_progress( ++count , max_iteration ) );
	}

	/*	exact null standard deviation of the match frequency	*/
	const double sigma = 0.5 / sqrt( (double)param.lin_s );

	results.gate = 5.6 * sigma;
	results.max_corr = 0.0;
	results.above = 0;
	results.mask_a = -1;
	results.mask_b = -1;
	results.n_recover = 0;

	int best_a = 0 , best_b = 0;
	double best_corr = 0.0;

	/**
	 *  Matsui scan with argmax: for every non-zero mask pair (a, b) count how often the parities of (P0 & a) and (C0 & b) agree;
	 *  keep the pair with the largest |bias| as the recovery candidate. Same cost as the ca_05 scan - the argmax adds two comparisons per pair.
	 */
	for( int a = 1 ; a < 256 ; a++ )
		for( int b = 1 ; b < 256 ; b++ )
		{
			int match = 0;
			for( int k = 0 ; k < param.lin_s ; k++ )
				if( par[msg_p0[k] & a] == par[msg_c0[k] & b] )
					match++;
			const double corr = (double)match / (double)param.lin_s - 0.5;
			if( fabs( corr ) > fabs( best_corr ) )
			{
				best_corr = corr;
				best_a = a;
				best_b = b;
			}
			if( fabs( corr ) > results.max_corr )
				results.max_corr = fabs( corr );
			if( fabs( corr ) > results.gate )
				results.above += 1;
		}

	results.mask_a = best_a;
	results.mask_b = best_b;

	//	Stage B - the fresh, independent holdout half
	for( int i = 0 ; i < param.lin_s ; i++ )
	{
		ca_gen_input( ctx );
		ca_encode( results.cipher , ctx , pwd );
		msg_p0[i] = ctx->text[0];
		msg_c0[i] = ctx->enc_text[0];

		ca_processing( ctx , update_progress( ++count , max_iteration ) );
	}

	/*	re-measure ONLY the candidate: no rescan, no multiplicity	*/
	int hold_match = 0;
	for( int k = 0 ; k < param.lin_s ; k++ )
		if( par[msg_p0[k] & best_a] == par[msg_c0[k] & best_b] )
			hold_match++;

	results.hold_corr = (double)hold_match / (double)param.lin_s - 0.5;
	results.z_hold = results.hold_corr / sigma;

	/*	recovery event: the holdout confirms the stage-A candidate	*/
	results.rc = ( fabs( results.z_hold ) <= 5.6 );
	if( !results.rc )
		results.n_recover = 1;
	return results;
}

//	-------------------------------------------------------------------------------------	API
/**
 * What: runs the mask recovery suite for all three ciphers - per iteration a fresh password, a fresh zeroed struct per cipher (the house seed - 
 *		the trace must show that iteration's measurement, not a running aggregate), the per-iteration trace line, ca_end_eval with res.rc, then the aggregation block, 
 *		and the report at the bottom of this function after the loop closes.
 * Why: the iteration proportion against _ci_lower (ca_passed) is the suite's verdict - a single recovery event must not abort the run; the report exists to hand the recovered mask pair to the analyst.
 */
bool ca_eval_mask_recovery( struct ca_context *const ctx , const struct ca_params param )
{
	struct result results[] =
	{
		  { 0 , 0.0 , 0.0 , 0 , -1 , -1 , 0.0 , 0.0 , 0 , false }
		, { 1 , 0.0 , 0.0 , 0 , -1 , -1 , 0.0 , 0.0 , 0 , false }
		, { 2 , 0.0 , 0.0 , 0 , -1 , -1 , 0.0 , 0.0 , 0 , false }
	};
	bool ans = true;

	trace_header( ctx , param );

	/*	populate the parity table once: popcount & 1 for every mask value	*/
	for( int i = 0; i < 256; i++ )
	{
		uint8_t x = (uint8_t)i;
		x = (uint8_t)((x & 0x55) + ((x >> 1) & 0x55));
		x = (uint8_t)((x & 0x33) + ((x >> 2) & 0x33));
		x = (uint8_t)((x & 0x0F) + ((x >> 4) & 0x0F));
		par[i] = (uint8_t)(x & 1);
	}

	uint16_t count = 0;
	while( ctx->keepon && count < ctx->num_tests * 40 )
	{
		uint64_t pwd[8];
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );  // fresh password per iteration - the house null

		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			struct result result = { i , 0.0 , 0.0 , 0 , -1 , -1 , 0.0 , 0.0 , 0 , false };
			const struct result res = eval_mask_recovery( ctx , param , pwd , result );

			if( res.rc )
				trace_fmt( " %s: max_corr=%.6f, gate=%.6f, above=%u, hold z=%+.2f"
					, cipher_names[i] , res.max_corr , res.gate , res.above , res.z_hold );
			else
				trace_fmt( " %s: RECOVERED mask %02x/%02x, stage %.6f, holdout %.6f (z=%+.2f), above=%u"
					, cipher_names[i] , res.mask_a , res.mask_b , res.max_corr
					, res.hold_corr , res.z_hold , res.above );

			count += 1;
			ca_end_eval( i , ctx , res.rc );
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too

			//	Aggregate the results
			results[i].above += res.above;		/* event count - summed always */
			results[i].n_recover += res.n_recover;	/* recovery events - summed always */
			if( fabs( res.z_hold ) > fabs( results[i].z_hold ) )
				results[i].z_hold = res.z_hold;	/* diagnostic z - worst |z|, summed always */
			if( res.rc )	/* verdict-adjacent maxima on PASS - the ca_05 pattern */
			{
				results[i].max_corr = max( results[i].max_corr , res.max_corr );
				results[i].gate = max( results[i].gate , res.gate );
			}
			else	/* last recovery's localisation - the ca_01 pattern */
			{
				results[i].mask_a = res.mask_a;
				results[i].mask_b = res.mask_b;
				results[i].hold_corr = res.hold_corr;
			}
		}
	}

	FILE *fd = fopen( CRYPTANALYSIS_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		char tmp2[20] = { 0 };
		/** 
		 * What: builds the human-readable size tag "(iterations - data size)" into tmp2 (B / KB / MB tier).
		 * Why: the report's reader sees the data size at a glance without opening the trace; the tag is the only place the tier is shown.
		 */
		fprintf( fd , "------\n %-30.30s %14.14s | %15s | %15s | %15s | %15s | %15s | %15s | %-15s\n"
			, ctx->label , ca_qty_size( ctx , tmp2 ) , "max corr" , "gate" , "above" , "recover" , "mask (a/b)" , "hold z" , "Status" );
		fprintf( fd , " ----------------------------------------------|-%15s-|-%15s-|-%15s-|-%15s-|-%15s-|-%15s-|-%13s\n"
			, "---------------" , "---------------" , "---------------" , "---------------"
			, "---------------" , "---------------" , "---------------" );

		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			char msk[16] = { 0 };
			if( results[i].mask_a < 0 )
				sprintf( msk , "-" );
			else
				sprintf( msk , "%02x/%02x" , results[i].mask_a , results[i].mask_b );
			fprintf( fd , " %45s | %15.6f | %15.6f | % 15d | % 15d | %15s | %15.4f | %s\n"
				, cipher_names[i] , results[i].max_corr , results[i].gate
				, results[i].above , results[i].n_recover , msk , results[i].z_hold
				, ca_passed( i , ctx ) ? "PASS" : "**FAIL"
			);
		}
		fclose( fd );
	}
	return ans;
}
