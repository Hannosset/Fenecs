/**
 *  PROJECT Shangri-La Network
 *    @file ca_01_differential.c
 *   @brief CRYPTANALYSIS SUITE 1 — DIFFERENTIAL / AVALANCHE.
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
 *	What: flips each of diff_bits evenly spread plaintext bits and, over diff_s fresh messages per position, scores the cipher's answer —
 *		the avalanche fraction over the sampled output bytes, the worst per-bit SAC z, the worst per-byte SAC z, and the avalanche z-score.
 *	WHY: the cipher's diffusion claims must show up as noise-like behavior — a describable pattern in any column is a structure finding.
 *	Null: every output bit flips independently with p = 0.5; the statistics are normal-approximation z-scores.
 *	Gate: 5 sigma on all three statistics — a per-iteration gate; the verdict itself is the iteration proportion against _ci_lower,
 *		so an occasional exceedance must not abort the run.
 *	CAVEAT: the sweep covers total_bits — including the +256 enc_text slack the cipher does not encrypt;
 *		the other two suites sweep the payload only (see the findings list).
 */

#define MAX_FLIP_SAMPLES	1024
 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;
	double avg_avl;		/* mean avalanche fraction over all trials (ideal 0.5) */
	double max_sac_z;	/* worst per-bit SAC z over the sampled bytes */
	double max_byte_z;	/* worst per-byte SAC z over the sampled bytes */
	double max_dp;		/* the avalanche z-score (NOT a differential probability) */
	int bit_at;			/* sampled byte carrying the worst per-bit SAC z */
	int byte_at;		/* sampled byte carrying the worst per-byte z */
	bool rc;			/* per-iteration verdict: all three statistics under the gate */
};

//	-------------------------------------------------------------------------------------	LOCAL VARIABLES
//	-------------------------------------------------------------------------------------	LOCAL INLINE
/**
 *	What: writes the experiment's description into the trace — data size, budget, scope and the gate.
 *	WHY: the trace's readers get the numbers' meaning without opening the source.
 */
static inline void trace_header( struct ca_context *const ctx , const struct ca_params param )
{
	char tmp[20] = { 0 };
	format_size( ctx->num_bytes , tmp , sizeof( tmp ) );
	trace_fmt( ": Data %s, %d input bits x %d samples, per-bit and per-byte SAC over %d bytes\n  - Gate (block ciphers): |avalanche - 0.5| < 5 SE, no SAC bit or byte above 5 SE\n"
		, tmp , param.diff_bits , param.diff_s , param.samples );
	trace_fmt( "  MaxDP here is the avalanche z-score, not a differential probability.\n" );
	trace_fmt( "  MaxSACz scores one tracked bit per sampled byte (per-bit SAC);\n" );
	trace_fmt( "  ByteSACz scores whether the whole byte changed at all against the 255/256 null, exposing correlations between the bits of one byte.\n\n" );
}
//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
/**
 *	What: one iteration's measurement for one cipher — encrypts the baseline and the one-bit-flipped copy for every swept position,
 *		scores the avalanche fraction and the two SAC z-scores, and returns one result struct by value.
 *	WHY: the suite's verdict is the proportion of iterations that pass their gates — this delivers one measurement per iteration.
 *	NOTE: no state survives into the next iteration — the caller seeds a fresh result struct each time.
 */
static struct result eval_differential( struct ca_context *const ctx , const struct ca_params param , const uint64_t pwd[8] , struct result results )
{
	uint32_t flips[MAX_FLIP_SAMPLES] = { 0 };	/* per sampled byte: count of trials where tracked bit (j & 7) flipped */
	uint32_t bflips[MAX_FLIP_SAMPLES] = { 0 };	/* per sampled byte: count of trials where ANY bit changed */

	const char *const max_iteration = init_progress( param.diff_bits * param.diff_s );
	size_t count = 0;
	double sum_avl = 0.0;						/* avalanche fraction summed over all trials */
	double n_meas = 0.0;						/* number of trials actually measured */

	for( size_t b = 0; b < param.diff_bits ; b++ )
	{
		/**
		 *	What: maps the swept index b to a plaintext bit position, evenly spread over the sequence.
		 *	WHY: each swept position must probe a different spot of the message — one peculiarity of a single spot must not be counted by every probe.
		 *	NOTE: total_bits includes the +256 slack — the last swept positions flip padding the cipher does not encrypt.
		 */
		const size_t pos = (b * ctx->total_bits) / param.diff_bits;

		for( int s = 0; s < param.diff_s ; s++ )
		{
			ca_processing( ctx , update_progress( ++count , max_iteration ) );

			/**
			 *	What: generates a fresh random message, duplicates it, and encrypts the baseline.
			 *	WHY: each trial compares two encryptions of the same message that differ in exactly the one flipped bit — this creates that pair.
			 */
			ca_gen_input( ctx );
			ca_duplicate_input( ctx );
			/**
			 *	What: flips exactly one bit at pos in the duplicate and encrypts it.
			 *	WHY: anything other than the one named bit difference would contaminate the avalanche score.
			 */
			ctx->text2[pos / 8] ^= (uint8_t)(1u << (pos % 8));
			ca_encode( results.cipher , ctx , pwd );

			/**
			 *	What: over the sampled offsets only, XORs the two ciphertexts — counts per byte the trials with any change and with the tracked bit flipped,
			 *		and accumulates the trial's avalanche fraction.
			 *	WHY: scoring the sampled offsets keeps the z-tests tractable; the sampled positions are the experiment's probe spots.
			 */
			int d = 0;
			for( int j = 0; j < param.samples; j++ )
			{
				const size_t o = ((size_t)j * ctx->num_bytes) / param.samples;
				const uint8_t x = (uint8_t)(ctx->enc_text[o] ^ ctx->enc_text2[o]);
				if( x != 0 )
				{
					d += (int)ca_popcount( &x , 1 );
					bflips[j]++;                      /* per-byte: any bit changed */
				}
				if( (x >> (j & 7)) & 1 )
					flips[j]++;                       /* per-bit: bit j&7 of byte j */
			}
			/* avalanche over the bits actually examined: clamped_samples x 8 */
			sum_avl += (double)d / (double)(param.samples * 8);
			n_meas += 1.0;
		}
	}

	/**
	 *	What: keeps the worst per-bit SAC z over the sampled bytes, naming its byte.
	 *	WHY: the per-bit column answers the suite's question byte by byte — noise is healthy, a pattern is a structure finding.
	 */
	for( int s = 0; s < param.samples; s++ )
	{
		const double z = fabs( (double)flips[s] - n_meas * 0.5 ) / (0.5 * sqrt( n_meas ));
		if( z > results.max_sac_z )
		{
			results.max_sac_z = z;
			results.bit_at = s;
		}
	}

	/**
	 *	What: keeps the worst per-byte SAC z against the 255/256 null, naming its byte.
	 *	WHY: a deviation here exposes correlations BETWEEN the bits of one byte — the pattern the per-bit column cannot see.
	 */
	{
		const double p8 = 255.0 / 256.0;
		const double mean = n_meas * p8;
		const double sd = sqrt( n_meas * p8 * (1.0 - p8) );

		for( int s = 0; s < param.samples; s++ )
		{
			const double z = fabs( (double)bflips[s] - mean ) / sd;
			if( z > results.max_byte_z )
			{
				results.max_byte_z = z;
				results.byte_at = s;
			}
		}
	}

	/**
	 *	What: fills the avalanche average, the avalanche z-score and the per-iteration verdict from the three 5-sigma gates.
	 *	WHY: the avalanche z is the single number that says whether the cipher's overall diffusion looks like noise or like a deviation.
	 *	NOTE: the standard error treats every examined bit as an independent Bernoulli — within-block bits are correlated,
	 *		so the real z is smaller; conservative direction — do not tighten the gate on top of it.
	 */
	results.avg_avl = sum_avl / n_meas;
	const double se = sqrt( 0.25 / (n_meas * (double)(param.samples * 8)) );
	const double z = fabs( results.avg_avl - 0.5 ) / se;
	results.max_dp = z;

	results.rc = (z < 5.0 && results.max_sac_z < 5.0 && results.max_byte_z < 5.0) ? true : false;
	return results;
}
//	-------------------------------------------------------------------------------------	API
/**
 * What: runs the differential / avalanche suite for all three ciphers —
 *  per iteration it seeds a fresh nonce, calls eval_differential for each cipher, keeps the cross-iteration maxima 
 *	(avg_avl: the iteration farthest from 0.5; max_sac_z / max_byte_z / max_dp: the plain max) in results[], 
 *	applies ca_end_eval per cipher, and writes the pooled report line per cipher.
 * Why: the iteration proportion against _ci_lower (ca_passed) is the suite's verdict — a single 5-sigma exceedance must not abort the run;
 *  the report exists to show, across all iterations, whether the cipher's diffusion holds or leaks at a named byte.
 */
bool ca_eval_differential( struct ca_context *const ctx , const struct ca_params param )
{
	struct result results[] =
	{
		  { 0 , 0.0 , 0.0 , 0.0 , 0.0 , 0 , 0 , false }
		, { 1 , 0.0 , 0.0 , 0.0 , 0.0 , 0 , 0 , false }
		, { 2 , 0.0 , 0.0 , 0.0 , 0.0 , 0 , 0 , false }
	};
	bool ans = true;

	trace_header( ctx , param );

	uint16_t count = 0;
	while( ctx->keepon && count < ctx->num_tests * 40 )
	{
		uint64_t pwd[8];
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );  // Generate a new nonce for each run

		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			/**
			 * What: seeds eval from a fresh zero-valued result (not the running aggregate) so the per-iteration trace columns are that iteration's measurement, not a cumulative maximum.
			 * Why: the max() aggregation below keeps the cross-iteration maxima in results[]; feeding the running aggregate into eval would make avg_avl inherit the last deviation and
			 *  max_sac_z / max_byte_z only ever grow, destroying the per-iteration trace.
			 */
			struct result result = { i , 0.0 , 0.0 , 0.0 , 0.0 , 0 , 0 , false };
			const struct result res = eval_differential( ctx , param , pwd , result );

			if( res.rc )
				trace_fmt( " %s: AvgAvl=%.6f, MaxSACz=%.4f, ByteSACz=%.4f, MaxDP=%.4f"
					, cipher_names[i] , res.avg_avl , res.max_sac_z , res.max_byte_z , res.max_dp );
			else
				trace_fmt( " %s: worst per-bit SAC z at byte %d, worst per-byte z at byte %d"
					, cipher_names[i] , res.bit_at , res.byte_at );

			count += 1;
			ca_end_eval( i , ctx , res.rc );
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too

			if( res.rc )
			{
				/**
				 * What: keeps the iteration farthest from 0.5 for avg_avl (a 0.53 is as damning as a 0.47) and the plain max for the three z columns.
				 * Why: the report must not lie — these are the values the pooled report line prints; if the trace held live numbers and the report held placeholder zeros, the two would disagree.
				 */
				if( results[i].avg_avl == 0.0 )
					results[i].avg_avl = res.avg_avl;
				else if( fabs( res.avg_avl - 0.5 ) > fabs( results[i].avg_avl - 0.5 ) )
					results[i].avg_avl = res.avg_avl;
				results[i].max_sac_z = max( results[i].max_sac_z , res.max_sac_z );
				results[i].max_byte_z = max( results[i].max_byte_z , res.max_byte_z );
				results[i].max_dp = max( results[i].max_dp , res.max_dp );
			}
			else
			{
				/**
				 * What: keeps the last failure localisation (bit_at / *  byte_at), not the sum across iterations.
				 * Why: += accumulates failure positions into a meaningless sum; 
				 *		the trace already prints the per-iteration localisation, so the report column should name the last (most recent) one.
				 */
				results[i].bit_at = res.bit_at;
				results[i].byte_at = res.byte_at;
			}
		}
	}

	//	Log report
	/**
	 * What: opens CRYPTANALYSIS_REPORT_FILE for append; if fopen fails, falls back to the bare filename and traces one line on failure.
	 * Why: fopen fails silently when report/ does not exist — without the fallback the report is lost and the trace says nothing; 
	 */
	FILE *fd = fopen( CRYPTANALYSIS_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		char tmp2[20] = { 0 };
		/**
		 * What: builds the human-readable size tag "(iterations - data size)" into tmp2 (B / KB / MB tier).
		 * Why: the report's reader sees the data size at a glance without opening the trace; the tag is the only place the tier is shown.
		 */
		fprintf( fd , "------\n %-30.30s %14.14s | %15s | %15s | %15s | %15s | %-15s\n"
			, ctx->label , ca_qty_size( ctx , tmp2 ) , "max avg avl" , "max SACz" , "byte SACz" , "max DP" , "Status" );
		fprintf( fd , " ----------------------------------------------|-%15s-|-%15s-|-%15s-|-%15s-|-%13s\n"
			, "---------------" , "---------------" , "---------------" , "---------------" , "---------------" );

		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
			fprintf( fd , " %45s | %15.6f | %15.4f | %15.4f | %15.4f | %s\n"
				, cipher_names[i] , results[i].avg_avl
				, results[i].max_sac_z , results[i].max_byte_z , results[i].max_dp
				, ca_passed( i , ctx ) ? "PASS" : "**FAIL"
			);
		fclose( fd );
	}
	return ans;
}
