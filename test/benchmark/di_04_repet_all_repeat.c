/**
 *  PROJECT Shangri-La Network
 *    @file di_04_repet_all_repeat.c
 *   @brief SUITE 4 — ALL REPEAT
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
	SUITE 4 — ALL REPEAT

	The plaintext is ONE random block tiled across the whole message, so every block carries identical content. 
	A cipher without state-period artifacts must turn identical plaintext blocks into pairwise-distinct ciphertext blocks — 
	any duplicate ciphertext block means the encryption of position i leaked into position j (short state cycle, ECB-style behavior, or a constant sub-layer).

	Verdict: per-iteration rc — block_unicity over the ciphertext must return 0 (no duplicate aligned block). The input hook replaces the default random generator for this suite only.
 */

#include "benchmark.h"
 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;
	size_t duplicate[MAX_SIZE_ARR];		//	1-based offset of the first duplicate ciphertext block, 0 = none (PASS)
	bool rc;			/* per-iteration verdict: no duplicate ciphertext block at any size rung */
};
//	-------------------------------------------------------------------------------------	LOCAL VARIABLES
//	-------------------------------------------------------------------------------------	LOCAL INLINE
static inline void trace_header( struct di_context *const ctx , const struct di_params param )
{
	//	Header prints before the first di_gen_input: ctx->num_bytes is not valid yet.
	trace_fmt( "\n one random block tiled across the whole message: no two ciphertext blocks may be identical\n" );
}
//	Fill `text` with ONE random block, tiled: every lr_fbb-byte block of the message carries the same random content. 
//	Returns whether the tiling covered the message exactly (sizes here are block-multiples, so true).
//	CONSTRAINT: buffer holds 512 bytes, so this assumes 2*FBB <= 512 — an FBB above 256 would overflow the stack buffer (see the discrepancy list).
static bool gen_identical_block( uint8_t *const text , const size_t n )
{
	const size_t num_bytes = FENECS_MIN_BLOCK * ((n + (FENECS_MIN_BLOCK - 1)) / FENECS_MIN_BLOCK);
	const size_t lr_fbb = 2 * get_feistel_block_byte( num_bytes );

	//	Generate a random block: fresh content every call, so a stale random
	//	draw can never be mistaken for a cipher artifact.
	uint8_t buffer[32 * sizeof( uint64_t ) * 2] = { 0 };
	for( int i = 0 ; i < lr_fbb ; i++ )
		buffer[i] = prng_next() % 256;

	//	Tile the block across the whole message.
	size_t i = 0;
	while( i < num_bytes )
	{
		memcpy( text + i , buffer , lr_fbb );
		i += lr_fbb;
	}
	return i == num_bytes;
}
//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
//	One eval pass: for every size rung, generate the tiled plaintext and scan the ciphertext for duplicate aligned blocks. di_gen_input resets both guards, so the encode always runs fresh.
static struct result eval_repet_all_repeat( struct di_context *const ctx , const struct di_params param , const uint64_t pwd[8] , struct result results )
{
	results.rc = true;
	for( int i = 0 ; i < MAX_SIZE_ARR ; i++ )
	{
		char tmp[20];
		di_processing( ctx , format_size( param.msg_size[i] , tmp , sizeof( tmp ) ) );
		di_gen_input( ctx , param.msg_size[i] );		//	routes through the hook: tiled random block
		di_encode( results.cipher , ctx , pwd );
		results.duplicate[i] = block_unicity( ctx->enc_text , ctx->enc_len , 2 * get_feistel_block_byte( param.msg_size[i] ) );
		results.rc &= results.duplicate[i] == 0;		//	any duplicate block fails the iteration
	}
	return results;
}
//	-------------------------------------------------------------------------------------	API
bool di_eval_repet_all_repeat( struct di_context *const ctx , const struct di_params param )
{
	struct result results[] =
	{
		  { 0 , { 0 } , true }
		, { 1 , { 0 } , true }
		, { 2 , { 0 } , true }
	};
	bool ans = true;

	trace_header( ctx , param );

	//	Input override for this suite only: the context is per-suite, so the hook never leaks into other suites.
	ctx->specific_gen_input = gen_identical_block;

	while( ctx->keepon )
	{
		uint64_t pwd[8];
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );  // fresh nonce per run: several pwd draws, so one coincidental block match cannot mask a real one

		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			struct result result = { i , { 0 } , true };
			const struct result res = eval_repet_all_repeat( ctx , param , pwd , result );

			if( res.rc )
				trace_fmt( " %s: all blocks are different" , cipher_names[i] );
			else
				trace_fmt( " %s: at least one block identical" , cipher_names[i] );

			di_end_eval( i , ctx , res.rc );

			if( res.rc == false )
			{
				//	Localize: the size and the offset of the first duplicate.
				trace_fmt( "\t%10s | %20s\n" , "size" , "duplicate found at" );
				trace_fmt( "\t%10s-|-%20s\n" , "----------" , "--------------------" );
				for( int k = 0 ; k < MAX_SIZE_ARR ; k++ )
				{
					char tmp[10] = { 0 };
					format_size( param.msg_size[k] , tmp , sizeof( tmp ) );
					char tmp2[10] = { 0 };
					format_thsep( res.duplicate[k] , tmp2 , sizeof( tmp2 ) );
					trace_fmt( "\t%10s | %10s\n" , tmp , tmp2 );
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
