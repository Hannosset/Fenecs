/**
 *  PROJECT Shangri-La Network
 *    @file ca_20_differential_linear.c
 *   @brief CRYPTANALYSIS SUITE 20 ? DIFFERENTIAL-LINEAR (Langford?Hellman composite).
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
 *  What: sweeps diff_bits evenly spread plaintext positions x diff_s fresh pairs each ?
 *  the differential-family idiom ? where each pair is (X, X with one bit flipped), then scores the LINEAR side of the output difference:
 *  for every byte mask beta, the parity correlation of beta.D over the pairs, D = C ^ C'.
 *  WHY: the battery measures differential and linear families separately;
 *  this suite measures their linkage ? a fixed input difference biasing a linear functional of the output difference, the composite neither Differential nor Linear reaches.
 *  Null: under perfect diffusion D is uniform per byte, so every parity count is Bin(N, 1/2): per-byte z ~ N(0,1), pooled z over the sampled bytes ~ N(0,1).
 *  Gate: |pooled z| > 5.0 flags ? Bonferroni headroom over the 255-mask family (the masks overlap, so the null max sits near 3.5, not 3.0).
 *  CAVEATS: the sweep covers total_bits ? including the +256 enc_text slack the cipher does not encrypt (same convention and caveat as suite 1);
 *  the sampled bytes lie inside the real ciphertext only. maxByteZ is DISPLAY ONLY (small-N inflation, the battery's standing erratum family).
 *  COST: exactly 2 live encryptions per trial via the lazy dual-plaintext state machine (ca_gen_input -> ca_duplicate_input -> XOR -> ca_encode), same shape as suite 1.
 */

#define DL_GATE		5.0		/* pooled z gate; Bonferroni headroom over the 255-mask family */
#define DL_MASKS	255		/* byte masks 1..255; mask 0 is the trivial all-zero mask */

 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;
	double zpool;		/* pooled z of the worst mask (signed) */
	double maxbytez;	/* worst per-byte z over all masks and bytes — DISPLAY ONLY */
	int mask_at;		/* mask carrying the worst pooled z */
	bool ran;			/* the iteration actually measured: harness faults never reach ca_end_eval */
	bool rc;			/* per-iteration verdict: pooled z under the gate */
};

//	-------------------------------------------------------------------------------------	LOCAL VARIABLES
//	-------------------------------------------------------------------------------------	LOCAL INLINE
/**
 *	What: parity of a byte under a mask — the linear functional beta.D the suite measures.
 *	WHY: the composite statistic is a plain bit-parity correlation; no hidden machinery.
 */
static inline int dl_parity( uint8_t v )
{
	v ^= v >> 4; v ^= v >> 2; v ^= v >> 1;
	return v & 1;
}

/**
 *	What: writes the experiment's description into the trace — data size, budget, scope and the gate.
 *	WHY: the trace's readers get the numbers' meaning without opening the source.
 */
static inline void trace_header( struct ca_context *const ctx , const struct ca_params param )
{
	char tmp[20] = { 0 };
	format_size( ctx->num_bytes , tmp , sizeof( tmp ) );
	trace_fmt( ": Data %s, %d input positions x %d pairs, linear stage over %d sampled bytes x %d masks\n"
		, tmp , param.diff_bits , param.diff_s , param.samples , DL_MASKS );
	trace_fmt( "  - Langford-Hellman composite: stage A fixes one flipped input bit (differential-family idiom,\n" );
	trace_fmt( "    lazy dual-plaintext state machine: exactly 2 live encryptions per trial); stage B measures the\n" );
	trace_fmt( "    parity correlation of every byte mask against the OUTPUT DIFFERENCE: c(beta) over D = C ^ C'.\n" );
	trace_fmt( "  - Null: D uniform per byte => every parity count is Bin(N,1/2); per-byte z ~ N(0,1),\n" );
	trace_fmt( "    pooled z over the sampled bytes ~ N(0,1). Gate %.1f (headroom over the %d correlated masks:\n" , DL_GATE , DL_MASKS );
	trace_fmt( "    the null max sits near 3.5, so an excursion to ~3.5 is expected noise).\n" );
	trace_fmt( "  - Same pairing convention as suite 1: under the message-dependent KDF the two messages of a pair\n" );
	trace_fmt( "    run under different effective schedules; the composite measures the linkage across that pair.\n" );
	trace_fmt( "  - maxByteZ is DISPLAY ONLY (small-N inflation, the battery's standing erratum family).\n\n" );
}

//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
/**
 *  What: one iteration's measurement for one cipher ? for every swept position, 
 *	encrypts diff_s fresh (X, X-with-one-bit-flipped) pairs through the lazy state machine, accumulates the output-difference histogram over the sampled bytes,
 *  then scores all 255 mask parities: per-byte z and the pooled z.
 *  WHY: the suite's verdict is the proportion of iterations that pass their gates ? this delivers one measurement per iteration.
 *  NOTE: no state survives into the next iteration ? the caller seeds a fresh result struct each time.
 */
static struct result eval_differential_linear( struct ca_context *const ctx , const struct ca_params param , const uint64_t pwd[8] , struct result results )
{
	/**
	 *  per sampled byte: histogram of output-difference values over the trials ? the parity count for ANY mask is read back out of this one accumulation
	 */
	uint32_t( *hist )[256] = calloc( param.samples , sizeof( *hist ) );

	const char *const max_iteration = init_progress( param.diff_bits * param.diff_s );
	size_t count = 0;
	size_t trials = 0;						/* pairs actually measured (keepon may cut the grid short) */

	for( size_t b = 0 ; b < param.diff_bits && ctx->keepon ; b++ )
	{
		/**
		 *	What: maps the swept index b to a plaintext bit position, evenly spread over the sequence.
		 *  WHY: each swept position must probe a different spot of the message ? one peculiarity of a single spot must not be counted by every probe.
		 *  NOTE: total_bits includes the +256 slack ? same convention and caveat as suite 1.
		 */
		const size_t pos = (b * ctx->total_bits) / param.diff_bits;

		for( int s = 0 ; s < param.diff_s && ctx->keepon ; s++ )
		{
			ca_processing( ctx , update_progress( ++count , max_iteration ) );

			/**
			 *	What: generates a fresh random message, duplicates it, flips exactly one bit at pos in the duplicate, and lets the lazy state machine encrypt both.
			 *  WHY: each trial compares two encryptions of the same message differing in exactly the one flipped bit ? the differential stage of the composite.
			 */
			ca_gen_input( ctx );
			ca_duplicate_input( ctx );
			ctx->text2[pos / 8] ^= (uint8_t)(1u << (pos % 8));
			ca_encode( results.cipher , ctx , pwd );

			/**
			 *	What: over the sampled offsets only, accumulates the output-difference byte values.
			 *  WHY: one accumulation serves all 255 masks ? stage B reads its parity counts back out of the histograms, so the linear stage costs nothing extra.
			 */
			const size_t len = ctx->enc_len < ctx->enc_len2 ? ctx->enc_len : ctx->enc_len2;
			for( size_t j = 0 ; j < param.samples ; j++ )
			{
				const size_t off = (j * len) / param.samples;
				hist[j][ctx->enc_text[off] ^ ctx->enc_text2[off]]++;
			}
			trials++;
		}
	}

	if( trials == 0 )
	{
		/* nothing measured (keepon cut the run before the first trial) — a harness state, not a verdict */
		free( hist );
		results.ran = false;
		return results;
	}

	/**
	 *	What: stage B — for every byte mask, the parity correlation of the output difference per sampled byte (z against Bin(N,1/2)), then the pooled z over the sampled bytes.
	 *	WHY: pooled z is the decision statistic; maxByteZ is the display-only diagnostic.
	 */
	const double N = (double)trials;
	const double sd = sqrt( N ) / 2.0;				/* sd of the parity count: sqrt(N/4) */
	double maxzpool = 0.0 , maxbytez = 0.0;
	int mask_at = 0;
	double zpool_at = 0.0;

	for( int m = 1 ; m <= DL_MASKS ; m++ )
	{
		double zsum = 0.0;
		for( size_t j = 0 ; j < param.samples ; j++ )
		{
			uint32_t cnt = 0;
			for( int v = 0 ; v < 256 ; v++ )
				if( dl_parity( (uint8_t)(v & m) ) )
					cnt += hist[j][v];
			const double z = ((double)cnt - N / 2.0) / sd;
			zsum += z;
			if( fabs( z ) > maxbytez )
				maxbytez = fabs( z );
		}
		const double zp = zsum / sqrt( (double)param.samples );
		if( fabs( zp ) > maxzpool )
		{
			maxzpool = fabs( zp );
			zpool_at = zp;
			mask_at = m;
		}
	}

	results.zpool = zpool_at;
	results.maxbytez = maxbytez;
	results.mask_at = mask_at;
	results.ran = true;
	results.rc = maxzpool < DL_GATE;

	free( hist );
	return results;
}

//	-------------------------------------------------------------------------------------	A.P.I.
bool ca_eval_differential_linear( struct ca_context *const ctx , const struct ca_params param )
{
	struct result results[] =
	{
		  { 0 , 0.0 , 0.0 , 0 , false , false }
		, { 1 , 0.0 , 0.0 , 0 , false , false }
		, { 2 , 0.0 , 0.0 , 0 , false , false }
	};
	bool ans = true;

	trace_header( ctx , param );

	uint16_t count = 0;
	while( ctx->keepon && count < ctx->num_tests * 40 )
	{
		uint64_t pwd[8];
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );  // Generate a new nonce for each run

		for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			struct result result = { i , 0.0 , 0.0 , 0 , false , false };
			const struct result res = eval_differential_linear( ctx , param , pwd , result );
			count += 1;

			if( !res.ran )
				break;					/* harness fault or interrupted run: not a cipher measurement */

			trace_fmt( "  %s: zPool=%+.2f, (mask=0x%02x), maxByteZ=%+.2f"
				, cipher_names[i] , res.zpool , res.mask_at , res.maxbytez );
			ca_end_eval( i , ctx , res.rc );
			ans &= res.rc;				//	run-level verdict: a FAIL here must fail di_main's rc too
			results[i].zpool = res.zpool;
			results[i].maxbytez = res.maxbytez;
			results[i].mask_at = res.mask_at;
			results[i].ran = res.ran;
			results[i].rc = res.rc;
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
		fprintf( fd , "------\n %-30.30s %14.14s | %15s | %15s | %15s | %15s | %-15s\n" , ctx->label , ca_qty_size( ctx , tmp2 ) , "z-pool" , "z max byte" , "mask at" , "ran" , "Status");
		fprintf( fd , " ----------------------------------------------|-%15s-|-%15s-|-%15s-|-%15s-|-%13s\n" , "---------------" , "---------------" , "---------------" , "---------------" , "---------------" );
		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
			fprintf( fd , " %45s | %15.6f | %15.6f | %15d | %15s | %s\n"
				, cipher_names[i] , results[i].zpool
				, results[i].maxbytez , results[i].mask_at , results[i].ran ? "YES" : "**NO**"
				, ca_passed( i , ctx ) ? "PASS" : "**FAIL"
			);

		fclose( fd );
	}
	return ans;
}
