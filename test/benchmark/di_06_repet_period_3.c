/**
 *  PROJECT Shangri-La Network
 *    @file di_06_repet_period_3.c
 *   @brief <standard header description>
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
 /*	-------------------------------------------------------------------------------------
	SUITE 6 — ALL REPEAT PERIOD 3

	Two probes against one property: the cipher state must not cycle with a
	period of 3 blocks.

	  probe 1 — identical blocks: the plaintext hook tiles ONE random block across the message, so a state cycling with period 3 echoes alternating ciphertext blocks, 
				which block_unicity surfaces as duplicates.

	  probe 2 — period-3 content: the body is overwritten with a byte-level A/B/C template starting just past the first block. 
				Block n's content is then the template read at offset n*lrfbb — blocks repeat with period 3 (fully identical when lrfbb ≡ 0 mod 3,
				phase-shifted variants otherwise). A state period of 3 now produces a period that is 3 × 3 = 9 or 3 — either way, block_unicity catches the shortest period as duplicates.

	Verdict: per-iteration rc — BOTH block_unicity scans must return 0.
 */

#include "benchmark.h"
 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;
	size_t duplicate[MAX_SIZE_ARR];		//	probe 1: first duplicate ciphertext block (1-based), 0 = none
	size_t duplicate2[MAX_SIZE_ARR];	//	probe 2: same, for the A/B/C-template plaintext
	bool rc;			/* per-iteration verdict: both probes' scans under the gate */
};
//	-------------------------------------------------------------------------------------	LOCAL VARIABLES
//	-------------------------------------------------------------------------------------	LOCAL INLINE
static inline void trace_header( struct di_context *const ctx , const struct di_params param )
{
	//	Header prints before the first di_gen_input: ctx->num_bytes is not valid yet.
	trace_fmt( "\n identical blocks, then A/B/C-periodic content: a cipher state period of 3 would echo as repeating ciphertext blocks\n" );
}
/**
 *  Fill `text` with ONE random block, tiled: every lr_fbb-byte block of the message carries the same random content.
 *  Used by probe 1; probe 2 then overwrites the body with the template (see eval below).
 *  CONSTRAINT: buffer holds 512 bytes, so this assumes 2*FBB <= 512 — an FBB above 256 would overflow the stack buffer (see the discrepancy list).
 */
static bool gen_identical_block( uint8_t *const text , const size_t n )
{
	const size_t num_bytes = FENECS_MIN_BLOCK * ((n + (FENECS_MIN_BLOCK - 1)) / FENECS_MIN_BLOCK);
	const size_t lr_fbb = 2 * get_feistel_block_byte( num_bytes );

	/**
	 *  Generate a random block: fresh content every call, so a stale random draw can never be mistaken for a cipher artifact.
	 */
	uint8_t buffer[3 + 32 * sizeof( uint64_t ) * 2] = { 0 };
	for( int i = 0 ; i < lr_fbb ; i++ )
	{
		buffer[i++] = 'A';
		buffer[i++] = 'B';
		buffer[i] = 'C';
	}

	/**
	 *  Tile the block across the whole (rounded) message; the encoder encrypts the requested msg_size, so any partial tail block is cut.
	 */
	size_t i = 0;
	while( i < num_bytes )
	{
		memcpy( text + i , buffer , lr_fbb );
		i += lr_fbb;
	}
	return i == num_bytes;
}
//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
/**
 *  One eval pass, two probes per size rung.
 *  di_gen_input resets both guards, so the first encode always runs fresh; the template overwrite afterwards CHANGES the text,
 *  which misses the guard and forces the second encode — no framework touch needed.
 */
static struct result eval_repet_period_3( struct di_context *const ctx , const struct di_params param , const uint64_t pwd[8] , struct result results )
{
	results.rc = true;
	for( int i = 0 ; i < MAX_SIZE_ARR ; i++ )
	{
		const size_t lrfbb = 2 * get_feistel_block_byte( param.msg_size[i] );
		char tmp[20];
		di_processing( ctx , format_size( param.msg_size[i] , tmp , sizeof( tmp ) ) );

		//	probe 1: identical random blocks (routes through the hook).
		di_gen_input( ctx , param.msg_size[i] );
		di_encode( results.cipher , ctx , pwd );
		results.duplicate[i] = block_unicity( ctx->enc_text , ctx->enc_len , lrfbb );
		results.rc &= results.duplicate[i] == 0;

		/**
		 *  probe 2: overwrite from just past the first block with the A/B/C template — block contents then repeat with period 3.
		 *  Block 0 keeps its random content, so a surviving duplicate cannot be traced back to the hook.
		 */
		const char tmplt[] = { 'A' , 'B' , 'C' };
		for( size_t k = 3 * (lrfbb / 3) + 1 ; k < param.msg_size[i] ; k++ )
			ctx->text[k] = tmplt[k % 3];
		di_encode( results.cipher , ctx , pwd );
		results.duplicate2[i] = block_unicity( ctx->enc_text , ctx->enc_len , lrfbb );
		results.rc &= results.duplicate2[i] == 0;
	}
	return results;
}
//	-------------------------------------------------------------------------------------	API
bool di_eval_repet_period_3( struct di_context *const ctx , const struct di_params param )
{
	struct result results[] =
	{
		  { 0 , { 0 } , { 0 } , true }
		, { 1 , { 0 } , { 0 } , true }
		, { 2 , { 0 } , { 0 } , true }
	};
	bool ans = true;

	trace_header( ctx , param );

	/**
	 *  Input override for this suite only: the context is per-suite, so the hook never leaks into other suites.
	 */
	ctx->specific_gen_input = gen_identical_block;

	while( ctx->keepon )
	{
		uint64_t pwd[8];
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );  // fresh nonce per run: several pwd draws, so one coincidental block match cannot mask a real one

		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			struct result result = { i , { 0 } , { 0 } , true };
			const struct result res = eval_repet_period_3( ctx , param , pwd , result );

			if( res.rc )
				trace_fmt( " %s: all blocks are different" , cipher_names[i] );
			else
				trace_fmt( " %s: at least one block identical" , cipher_names[i] );

			di_end_eval( i , ctx , res.rc );

			if( res.rc == false )
			{
				//	Localize: both probes' first-duplicate offsets side by side.
				trace_fmt( "\t%10s | %20s\n" , "size" , "duplicate found at" );
				trace_fmt( "\t%10s-|-%20s\n" , "----------" , "--------------------" );
				for( int k = 0 ; k < MAX_SIZE_ARR ; k++ )
				{
					char tmp[10] = { 0 };
					format_size( param.msg_size[k] , tmp , sizeof( tmp ) );
					char tmp2[10] = { 0 };
					format_thsep( res.duplicate[k] , tmp2 , sizeof( tmp2 ) );
					char tmp3[10] = { 0 };
					format_thsep( res.duplicate2[k] , tmp3 , sizeof( tmp3 ) );
					trace_fmt( "\t%10s | % 8.8s - % 8.8s\n" , tmp , tmp2 , tmp3 );
				}
			}
			results[i].rc &= res.rc;
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too
		}
	}

	FILE *fd = fopen( DI_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		char tmp2[20] = { 0 };
		fprintf( fd , "------\n %-20.20s | %-15s\n" , ctx->label , "Status" );
		fprintf( fd , " ---------------------|-%13s\n" , "---------------" );

		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
			fprintf( fd , " %20s | %s\n" , cipher_names[i] , di_passed( i , ctx ) ? "PASS" : "**FAIL" );
		fclose( fd );
	}
	return ans;
}
