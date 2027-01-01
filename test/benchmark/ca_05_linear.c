/**
 *  PROJECT Shangri-La Network
 *    @file ca_05_linear.c
 *   @brief CRYPTANALYSIS SUITE 5 — LINEAR (Matsui).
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
 *	What: collects lin_s known plaintext/ciphertext pairs and tests all 255 x 255 byte-level linear masks —
 *		per pair, the null is that the parities of plaintext-byte and ciphertext-byte agree with probability 0.5.
 *	WHY: score whether the cipher carries a linear approximation an attacker can use — the cheapest known-plaintext attack class.
 *	Null: match frequency 0.5 per mask pair; sigma = 0.5/sqrt(N) is the exact standard deviation of the bias.
 *	Gate: |bias| above 5.6 sigma flags — the expected null maximum over the 65025 correlated pairs sits near 4.9 sigma,
 *		so the gate costs power (small biases undetected) but never false-fails a healthy cipher.
 *	CAVEAT: the masks act on byte 0 only — for a Feistel with an L/R split that is one word;
 *		a biased mixing path in the other half is invisible to this suite.
 */

#define MAX_LIN_SAMPLES	8192
 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;
	double max_corr;	/* worst |bias| over all mask pairs */
	double gate;		/* 5.6 * sigma; anything above it is a bias signal */
	uint32_t above;		/* count of pairs above the gate (always 0 unless max_corr > gate — see rc) */
	bool rc;			/* per-iteration verdict */
};
//	-------------------------------------------------------------------------------------	LOCAL INLINE
/**	One-line experiment description for the trace: parameters and the gate. */
static inline void trace_header( struct ca_context *const ctx , const struct ca_params param )
{
	char tmp[20] = { 0 };
	format_size( ctx->num_bytes , tmp , sizeof( tmp ) );
	trace_fmt( ": Data %s, %d samples, 255 x 255 mask pairs, gate: |bias| > 5.6 sigma\n" , tmp , param.lin_s );
	trace_fmt( "  sigma = 0.5/sqrt(N) is the true bias standard deviation\n" );
	trace_fmt( "  5.6 sigma: the expected null maximum over 65025 correlated pairs sits	near 4.9 sigma,\n" );
	trace_fmt( "    so a 5.0 gate false - fails a perfect cipher about once in 27 runs. 5.6 cuts that to about 1 in 700.\n\n" );
}

//	-------------------------------------------------------------------------------------	LOCAL VARIABLES
/**	Parity table for all 255 non-zero byte masks (mask 0 excluded: a zero
 *	mask trivially biases nothing — the degenerate constant approximation).
 *	Filled once at suite start. */
static uint8_t par[256];
//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
/**
 *	What: one iteration's measurement for one cipher — collects the sample pairs and scans every non-zero mask pair for a bias.
 *	WHY: the suite's verdict is the proportion of iterations free of an exploitable linear approximation — this delivers one measurement per iteration.
 */
static struct result eval_linear( struct ca_context *const ctx , const struct ca_params param , const uint64_t pwd[8] , struct result results )
{
	uint8_t msg_text_c0[MAX_LIN_SAMPLES] = { 0 };	/* plaintext byte 0 per sample */
	uint8_t msg_enc_c0[MAX_LIN_SAMPLES] = { 0 };	/* ciphertext byte 0 per sample */

	const char *const max_iteration = init_progress( param.lin_s );
	size_t count = 0;

	//	Take the first byte of the clear and of the enc message - max 8192 samples
	for( int i = 0 ; i < param.lin_s ; i++ )
	{
		ca_gen_input( ctx );
		ca_encode( results.cipher , ctx , pwd );
		msg_text_c0[i] = ctx->text[0];
		msg_enc_c0[i] = ctx->enc_text[0];

		ca_processing( ctx , update_progress( ++count , max_iteration ) );
	}

	/*	exact null standard deviation of the match frequency	*/
	const double sigma = 0.5 / sqrt( (double)param.lin_s );

	/* 5.6 sigma: the expected null maximum over 65025 correlated pairs sits near 4.9 sigma, so a 5.0 gate false-fails a perfect cipher about once in 27 runs. 5.6 cuts that to about 1 in 700. */
	results.gate = 5.6 * sigma;
	results.max_corr = 0.0;
	results.above = 0;

	/*	Matsui scan: for every non-zero mask pair (i, j) count how often the parities of (P0 & i) and (C0 & j) agree. match/N - 0.5 is the bias.
		Perf note: this is O(65025 * N) scans over the sample arrays; a 256x256 joint histogram of (P0, C0) collapses the same computation to ~256^3 ops (~32x faster) if this suite ever feels slow at high iteration counts.	
	*/
	for( int i = 1; i < 256; i++ )
		for( int j = 1; j < 256; j++ )
		{
			int match = 0;
			for( int k = 0; k < param.lin_s; k++ )
				if( par[msg_text_c0[k] & i] == par[msg_enc_c0[k] & j] )
					match++;
			const double corr = (double)match / (double)param.lin_s - 0.5;
			if( fabs( corr ) > results.max_corr )
				results.max_corr = fabs( corr );
			if( fabs( corr ) > results.gate )
				results.above += 1;
		}

	results.rc = (results.max_corr <= results.gate && results.above < 20);
	return results;
}
//	-------------------------------------------------------------------------------------	API
/**
 *	What: runs the linear suite for all three ciphers — one fresh key per iteration, one result per cipher, report on exit.
 *	WHY: maintain the battery loop — every suite in this battery follows the same round.
 */
bool ca_eval_linear( struct ca_context *const ctx , const struct ca_params param )
{
	struct result results[] =
	{
		  { 0 , 0.0 , 0.0 , 0 , false }
		, { 1 , 0.0 , 0.0 , 0 , false }
		, { 2 , 0.0 , 0.0 , 0 , false }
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
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );  // Generate a new nonce for each run

		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			struct result result = results[i];
			const struct result res = eval_linear( ctx , param , pwd , result );

			trace_fmt( " %s: max_corr=%.6f, gate=%.6f, above=%d"
				, cipher_names[i] , res.max_corr , res.gate , res.above );

			ca_end_eval( i , ctx , res.rc );
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too

			if( res.rc )
			{
				results[i].max_corr = max( results[i].max_corr , res.max_corr );
				results[i].gate = max( results[i].gate , res.gate );
				results[i].above = max( results[i].above , res.above );
			}
		}
	}

	//	Log report
	FILE *fd = fopen( CRYPTANALYSIS_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		char tmp2[20] = { 0 };
		fprintf( fd , "------\n %-30.30s %14.14s | %15s | %15s | %15s | %-15s\n"
			, ctx->label , ca_qty_size( ctx , tmp2 ) , "max corr" , "gate" , "above" , "Status" );
		fprintf( fd , " ----------------------------------------------|-%15s-|-%15s-|-%15s-|-%13s\n"
			, "---------------" , "---------------" , "---------------" , "---------------" );

		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
			fprintf( fd , " %45s | %15.6f | %15.6f | % 15d | %s\n"
				, cipher_names[i] , results[i].max_corr , results[i].gate , results[i].above
				, ca_passed( i , ctx ) ? "PASS" : "**FAIL"
			);
		fclose( fd );
	}
	return ans;
}
