/**
 *  PROJECT Shangri-La Network
 *    @file di_10_avalanche.c
 *   @brief Avalanche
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
	size_t flip_head[MAX_SIZE_ARR];	/* flip at byte 0: 0 = flipped block changed, 1 = survived identical */
	size_t flip_tail[MAX_SIZE_ARR];	/* flip at last byte: same convention */
	size_t ident_head[MAX_SIZE_ARR];	/* identical blocks C1 vs C2 after head flip — DISPLAY: diffusion spread */
	size_t ident_tail[MAX_SIZE_ARR];
	bool rc;			/* per-iteration verdict: both flip gates under the check */
};
//	-------------------------------------------------------------------------------------	LOCAL INLINE
static inline void trace_header( struct di_context *const ctx , const struct di_params param )
{
	//	Header prints before the first di_gen_input: ctx->num_bytes is not valid yet.
	trace_fmt( "\n one bit flipped in the duplicated plaintext: the block carrying the flip must change; surviving-block count is the diffusion display\n" );
}
//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
/**
 *  1 if the block containing plaintext byte `pos` carries the identical content in both ciphertexts, 0 if it changed.
 *  Block grid follows the block_unicity convention: aligned from ciphertext offset 0 ? see the header caveat below.
 */
static size_t flip_block_unchanged( const uint8_t *const a , const uint8_t *const b , const size_t pos , const size_t n )
{
	const size_t off = (pos / n) * n;
	return memcmp( a + off , b + off , n ) == 0;
}
//	Number of block-aligned positions where both ciphertexts carry the identical block.
static size_t count_equal_blocks( const uint8_t *const a , const uint8_t *const b , const size_t len , const size_t n )
{
	size_t cnt = 0;
	for( size_t off = 0 ; off + n <= len ; off += n )
		if( memcmp( a + off , b + off , n ) == 0 )
			cnt++;
	return cnt;
}
//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
static struct result eval_avalanche( struct di_context *const ctx , const struct di_params param , const uint64_t pwd[8] , struct result results )
{
	results.rc = true;
	for( int i = 0 ; i < MAX_SIZE_ARR ; i++ )
	{
		const size_t lrfbb = 2 * get_feistel_block_byte( param.msg_size[i] );
		char tmp[20];
		di_processing( ctx , format_size( param.msg_size[i] , tmp , sizeof( tmp ) ) );

		/**
		 *  One gen + one di_encode: both encoders RUN, enc_text and enc_text2 hold the same ciphertext C1 ? determinism already proven by di_09.
		 */
		di_gen_input( ctx , param.msg_size[i] );
		di_duplicate_input( ctx );
		di_encode( results.cipher , ctx , pwd );
		assert( ctx->enc_len2 == ctx->enc_len );

		/**
		 *  stage 1: flip the first byte of the first plaintext block.
		 *  text2 now differs from the CRC stored by the last encode, so di_encode2 RUNS and overwrites enc_text2 = C2.
		 */
		ctx->text2[0] ^= 0x01;
		di_encode2( results.cipher , ctx , pwd );
		results.flip_head[i] = flip_block_unchanged( ctx->enc_text , ctx->enc_text2 , 0 , lrfbb );
		results.ident_head[i] = count_equal_blocks( ctx->enc_text , ctx->enc_text2 , ctx->enc_len , lrfbb );
		results.rc &= results.flip_head[i] == 0;

		/**
		 *  stage 2: revert byte 0, flip the last byte of the last block.
		 *  The guard compares against the CRC stored by the LAST encode ? the state after stage 1 ?
		 *  so the revert+flip is guaranteed to miss the cache and encode2 RUNS again.
		 */
		ctx->text2[0] ^= 0x01;
		ctx->text2[param.msg_size[i] - 1] ^= 0x01;
		di_encode2( results.cipher , ctx , pwd );
		results.flip_tail[i] = flip_block_unchanged( ctx->enc_text , ctx->enc_text2 , param.msg_size[i] - 1 , lrfbb );
		results.ident_tail[i] = count_equal_blocks( ctx->enc_text , ctx->enc_text2 , ctx->enc_len , lrfbb );
		results.rc &= results.flip_tail[i] == 0;

		/**
		 *  OPTIONAL STRICT GATE ? enable ONLY if FENECS guarantees FULL bidirectional diffusion: any single-bit flip changes every block.
		 *  CAVEAT: for tiny messages the block is only a few bytes and a chance match costs 2^(-8*n) per block ? safe for n >= 8, noisy below.
		 *  results.rc &= results.ident_head[ i ] == 0; results.rc &= results.ident_tail[ i ] == 0;
		 */
	}
	return results;
}
//	-------------------------------------------------------------------------------------	API
bool di_eval_avalanche( struct di_context *const ctx , const struct di_params param )
{
	struct result results[] =
	{
		  { 0 , { 0 } , { 0 } , { 0 } , { 0 } , true }
		, { 1 , { 0 } , { 0 } , { 0 } , { 0 } , true }
		, { 2 , { 0 } , { 0 } , { 0 } , { 0 } , true }
	};
	bool ans = true;

	trace_header( ctx , param );

	//	Content-agnostic: the default random generator is the right input.
	ctx->specific_gen_input = NULL;

	while( ctx->keepon )
	{
		uint64_t pwd[8];
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );  // Generate a new nonce for each run

		for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			struct result result = { i , { 0 } , { 0 } , { 0 } , { 0 } , true };
			const struct result res = eval_avalanche( ctx , param , pwd , result );

			if( res.rc )
				trace_fmt( " %s: flipped block changes in both positions" , cipher_names[i] );
			else
				trace_fmt( " %s: flipped block survived identical" , cipher_names[i] );

			di_end_eval( i , ctx , res.rc );

			if( res.rc == false )
			{
				/**
				 *  Localize: flip-gate values (0 = flipped block changed) and the identical-block counts for both flip positions.
				 */
				trace_fmt( "\t%10s | %14s | %14s | %14s | %14s\n" , "size" , "1st flip blk" , "last flip blk" , "ident 1st" , "ident last" );
				trace_fmt( "\t%10s-|-%14s-|-%14s-|-%14s-|-%14s\n" , "----------" , "--------------" , "--------------" , "--------------" , "--------------" );
				for( int k = 0 ; k < MAX_SIZE_ARR ; k++ )
				{
					char tmp[10] = { 0 };
					format_size( param.msg_size[k] , tmp , sizeof( tmp ) );
					char tmp1[10] = { 0 };
					format_thsep( res.flip_head[k] , tmp1 , sizeof( tmp1 ) );
					char tmp2[10] = { 0 };
					format_thsep( res.flip_tail[k] , tmp2 , sizeof( tmp2 ) );
					char tmp3[10] = { 0 };
					format_thsep( res.ident_head[k] , tmp3 , sizeof( tmp3 ) );
					char tmp4[10] = { 0 };
					format_thsep( res.ident_tail[k] , tmp4 , sizeof( tmp4 ) );
					trace_fmt( "\t%10s | %14s | %14s | %14s | %14s\n" , tmp , tmp1 , tmp2 , tmp3 , tmp4 );
				}
			}
			results[i].rc &= res.rc;
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too
		}
	}

	FILE *fd = fopen( DI_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		fprintf( fd , "------\n" );
		fprintf( fd , " Avalanche            |   flip 1st |  flip last | Status         \n" );
		fprintf( fd , " ---------------------|------------|------------|----------------\n" );
		for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			char tmp1[10] = { 0 };
			format_thsep( results[i].flip_head[0] , tmp1 , sizeof( tmp1 ) );
			char tmp2[10] = { 0 };
			format_thsep( results[i].flip_tail[0] , tmp2 , sizeof( tmp2 ) );
			fprintf( fd , " %20s | %10s | %10s | %s\n" , cipher_names[i] , tmp1 , tmp2 , results[i].rc ? "PASS" : "FAIL" );
		}
		fclose( fd );
	}

	return ans;
}
