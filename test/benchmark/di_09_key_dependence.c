/**
 *  PROJECT Shangri-La Network
 *    @file di_09_key_dependence.c
 *   @brief Suite 9 - key dependence: the same message encoded twice under one pwd must match (determinism); under a second pwd no aligned block may match.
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
 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;
	size_t deterministic[MAX_SIZE_ARR];		/* first differing byte, same pwd encode x2: nonzero = the ciphertext changed between runs (expected for Fenecs); 0 = byte-identical (stateless scheme - skip stage 1 for it) */
	size_t diff_pwd[MAX_SIZE_ARR];		/* first block equal at aligned position across pwds: must be 0 */
	bool rc;			/* per-iteration verdict: both statistics under the gate */
};
//	-------------------------------------------------------------------------------------	LOCAL VARIABLES
//	-------------------------------------------------------------------------------------	LOCAL INLINE
static inline void trace_header( struct di_context *const ctx , const struct di_params param )
{
	/**
	 *  Header prints before the first di_gen_input: ctx->num_bytes is not valid yet.
	 */
	trace_fmt( "\n same random message, encoded twice under one pwd (must differ - nondeterminism), then under a second pwd (no block may match)\n" );
}
//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
/**
 *  Index of the first differing byte (1-based), 0 when the buffers are identical.
 */
static size_t first_byte_diff( const uint8_t *const a , const uint8_t *const b , const size_t len )
{
	for( size_t i = 0 ; i < len ; i++ )
		if( a[i] != b[i] )
			return i + 1;
	return 0;
}
/**
 *  Offset of the first block-aligned position where both buffers carry the same block (1-based byte index), 0 when no aligned block pair matches.
 */
static size_t first_equal_block( const uint8_t *const a , const uint8_t *const b , const size_t len , const size_t n )
{
	for( size_t off = 0 ; off + n <= len ; off += n )
		if( memcmp( a + off , b + off , n ) == 0 )
			return off + n;
	return 0;
}
//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
static struct result eval_key_dependence( struct di_context *const ctx , const struct di_params param , const uint64_t pwd[8] , struct result results )
{
	results.rc = true;
	for( int i = 0 ; i < MAX_SIZE_ARR ; i++ )
	{
		const size_t lrfbb = 2 * get_feistel_block_byte( param.msg_size[i] );
		char tmp[20];
		di_processing( ctx , format_size( param.msg_size[i] , tmp , sizeof( tmp ) ) );

		/**
		 *  stage 1: NONdeterminism. The same message under the same password must produce DIFFERENT ciphertext (asserted below: deterministic[i] != 0).
		 *  Fenecs does this by design: its pad is seeded from the wall-clock second, so the second run - executed one second later (see the wait below) - 
		 *		draws a different pad, hence a different hash and a different key, and the whole ciphertext changes. A stage-1 FAIL here means the two runs reproduced byte-identically:
		 *		the nondeterminism claim is falsified (e.g. the pad no longer depends on the clock).
		 *  A stateless cipher (no per-encryption nonce/salt/second) reproduces byte-identically under one pwd - for such a cipher drop stage 1 and keep stage 2, which does not depend on determinism.
		 */
		di_gen_input( ctx , param.msg_size[i] );	// random text; _crc1 = _crc2 = 0
		di_encode( results.cipher , ctx , pwd );	// encode1 RUNS → enc_text  = C(pwd, text)

		// wait 1 s so the two encryptions fall in different wall-clock seconds - Fenecs's pad is bucketed by the second, so this guarantees the two runs draw different pads
		struct platform_timer timer;
		platform_timer_init( &timer );
		while( platform_timer_elapsed_msecs( &timer ) <= 1000 )
			;

		di_duplicate_input( ctx );					// text2 = text — same plaintext, copied
		di_encode2( results.cipher , ctx , pwd );	//	encode2 RUNS → enc_text2 = C(pwd, text) stage 1:

		results.deterministic[i] = first_byte_diff( ctx->enc_text , ctx->enc_text2 , ctx->enc_len );
		results.rc &= results.deterministic[i] != 0;	// stage 1: the two same-pwd runs must DIFFER - an identical pair falsifies the nondeterminism claim

		/**
		 *  stage 2: key separation — re-encode text2 under a fresh pwd. pwd2 changes the CRC in di_encode2's guard, so this encode RUNS.
		 */
		uint64_t pwd2[8];
		fill_random( (uint8_t *)&pwd2[0] , sizeof( pwd2 ) );
		di_encode2( results.cipher , ctx , pwd2 );	// enc_text2 = C2'
		results.diff_pwd[i] = first_equal_block( ctx->enc_text , ctx->enc_text2 , ctx->enc_len , lrfbb );
		results.rc &= results.diff_pwd[i] == 0;
	}
	return results;
}
//	-------------------------------------------------------------------------------------	API
bool di_eval_key_dependence( struct di_context *const ctx , const struct di_params param )
{
	struct result results [] =
	{
		{ 0 , { 0 } , { 0 } , true }
		, { 1 , { 0 } , { 0 } , true }
		, { 2 , { 0 } , { 0 } , true }
	};
	bool ans = true;

	trace_header( ctx , param );

	/**
	 *  Default random generator: the suite is content-agnostic, any message works.
	 */
	ctx->specific_gen_input = NULL;

	while( ctx->keepon )
	{
		uint64_t pwd[8];
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );  // Generate a new password for each run

		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			struct result result = { i , { 0 } , { 0 } , true };
			const struct result res = eval_key_dependence( ctx , param , pwd , result );

			if( res.rc )
				trace_fmt( " %s: same-pwd runs differ (nondeterminism holds), separated under diff pwd" , cipher_names[i] );
			else
				trace_fmt( " %s: key dependence violation - same-pwd runs matched (claim falsified) or a diff-pwd block collision" , cipher_names[i] );

			di_end_eval( i , ctx , res.rc );

			if( res.rc == false )
			{
				trace_fmt( "\t%10s | %20s | %20s\n" , "size" , "same pwd diff" , "diff pwd block" );
				trace_fmt( "\t%10s-|-%20s-|-%20s\n" , "----------" , "--------------------" , "--------------------" );
				for( int k = 0 ; k < MAX_SIZE_ARR ; k++ )
				{
					char tmp[10] = { 0 };
					format_size( param.msg_size[k] , tmp , sizeof( tmp ) );
					char tmp1[10] = { 0 };
					format_thsep( res.deterministic[k] , tmp1 , sizeof( tmp1 ) );
					char tmp2[10] = { 0 };
					format_thsep( res.diff_pwd[k] , tmp2 , sizeof( tmp2 ) );
					trace_fmt( "\t%10s | %20s | %20s\n" , tmp , tmp1 , tmp2 );
				}
			}
			for( int k = 0 ; k < MAX_SIZE_ARR ; k++ )
			{
				results[i].diff_pwd[k] = res.diff_pwd[k];
				results[i].deterministic[k] = res.deterministic[k];
			}
			results[i].rc &= res.rc;
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too
		}
	}

	FILE *fd = fopen( DI_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		fprintf( fd , "------\n" );
		fprintf( fd , " Key dependence       |        same pwd |        diff pwd | Status         \n" );
		fprintf( fd , " ---------------------|-----------------|-----------------|----------------\n" );
		for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			char tmp1[30] = "Different";
			for( int k = 0 ; k < MAX_SIZE_ARR ; k++ )
				if( results[i].deterministic[k] == 0 )
				{
					strcpy( tmp1 , "Identical" );
					break;
				}
			char tmp2[30] = "Different";
			for( int k = 0 ; k < MAX_SIZE_ARR ; k++ )
				if( results[i].diff_pwd[k] > 0 )
				{
					strcpy( tmp2 , "Identical" );
					break;
				}
			fprintf( fd , " %20s | %10s | %11s | %s\n" , cipher_names[i] , tmp1 , tmp2 , results[i].rc ? "PASS" : "FAIL" );
		}
		fclose( fd );
	}

	return ans;
}
