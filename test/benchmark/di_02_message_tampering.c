/**
 *  PROJECT Shangri-La Network
 *    @file di_02_message_tampering.c
 *   @brief SUITE 2 — MESSAGE TAMPERING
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
 /*	----------------------------------------------------------------------------------------------------
	SUITE 2 — MESSAGE TAMPERING

	Single-bit flips in the ENCRYPTED BODY (past hdr_len) must never survive the MAC check. 
	The strategy is size-dependent: up to 1 KB the sweep is exhaustive — 
	every bit of every ciphertext byte; above 1 KB it samples one random bit per Feistel block, 
	plus four fixed anchor positions where a real exclusion bug (an off-by-one in the authenticated region) would hide: 
	the last byte of the object, the first byte of the data region, the first byte of the last block, and byte 0.

	Verdict: per-iteration rc — no flip may deserialize; the report shows the number of surviving flips, which must stay 0.
 */

#include "benchmark.h"
 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;
	size_t nr_bits;		//	total number of flipped bits that still allowed deserialization (DISPLAY: expected 0)
	/*	per-iteration verdict: not a single flipped body bit may deserialize */
	bool rc;
};
//	-------------------------------------------------------------------------------------	LOCAL VARIABLES
/*	the eight single-bit patterns, one per bit position of a byte */
static const uint8_t bitflip[] = { 0x01, 0x02, 0x04, 0x08 , 0x10, 0x20, 0x40 , 0x80 };
//	-------------------------------------------------------------------------------------	LOCAL INLINE
//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
/*	Flip body bits of a freshly serialized object, deserialize after each probe and restore. 
	The body is enc_text2[hdr_len .. enc_len2): exhaustive up to 1 KB, sampled above (one random bit per block), plus the four anchors — 
	which run at EVERY size and are the part a coverage regression cannot skip. 
*/
static struct result eval_message_tampering( struct di_context *const ctx , const struct di_params param , const uint64_t pwd[8] , struct result results )
{
	for( int i = 0 ; i < sizeof( param.msg_size ) / sizeof( param.msg_size[0] ) ; i++ )
	{
		char tmp[20];
		di_processing( ctx , format_size( param.msg_size[i] , tmp , sizeof( tmp ) ) );
		di_gen_input( ctx , param.msg_size[i] );
		di_serialize( results.cipher , ctx , pwd );
		const size_t flr_bbl = 2 * get_feistel_block_byte( ctx->enc_len2 );	//	Feistel left/right block byte length
		if( param.msg_size[i] <= 1024 )
		{
			/*	exhaustive sweep: small sizes are cheap, and a small object is where a boundary bug in the authenticated region shows first */
			for( size_t j = ctx->hdr_len ; j < ctx->enc_len2 ; j++ )
			{
				for( int k = 0 ; k < sizeof( bitflip ) / sizeof( bitflip[0] ) ; k++ )
				{
					ctx->enc_text2[j] ^= bitflip[k];
					if( di_deserialize( ctx , pwd ) )
					{
						results.nr_bits += 1;
						results.rc = false;
					}
					ctx->enc_text2[j] ^= bitflip[k];		//	restore before the next probe
				}
			}
		}
		else
			/*	sampled sweep: one random bit per block covers the body without paying the 8-bits-per-byte cost at 256 KB / 1 MB */
			for( size_t j = ctx->hdr_len ; j < ctx->enc_len2 ; j += flr_bbl )
			{
				const uint16_t atbyte = (uint16_t)(prng_next() % flr_bbl);
				const uint8_t atbit = (uint8_t)(prng_next() % 8);
				ctx->enc_text2[j + atbyte] ^= bitflip[atbit];
				if( di_deserialize( ctx , pwd ) )
				{
					results.nr_bits += 1;
					results.rc = false;
				}
				ctx->enc_text2[j + atbyte] ^= bitflip[atbit];	//	restore before the next block
			}
		/*	anchors: the positions where a real exclusion bug would hide — the tail of the object, the header/body boundary, the first byte of the last block, and byte 0 of the object.
			NOTE (pending): anchor 0 flips the FIRST HEADER byte, which is suite 1's territory; 
			it is kept as a cheap cross-check but adds no coverage suite 1 lacks — drop it or repoint it at the last byte of the header. 
		*/
		size_t anchor_off[4] = { 0 };
		anchor_off[1] = ctx->enc_len2 - 1;										//	last byte of the object — the MAC's tail guard
		anchor_off[2] = ctx->hdr_len;											//	first byte of the data region (header/body boundary)
		anchor_off[3] = ctx->enc_len2 - get_feistel_block_byte( ctx->enc_len );	//	first byte of the last block
		for( int at_anchor = 0 ; at_anchor < 4 ; at_anchor++ )
		{
			const size_t at = anchor_off[at_anchor];

			ctx->enc_text2[at] ^= 0x01;

			if( di_deserialize( ctx , pwd ) )
			{
				results.nr_bits += 1;
				results.rc = false;
			}
			ctx->enc_text2[at] ^= 0x01;				//	restore before the next anchor
		}
	}
	return results;
}
//	-------------------------------------------------------------------------------------	API
bool di_eval_message_tampering( struct di_context *const ctx , const struct di_params param )
{
	struct result results[] =
	{
		  { 0 , 0 , false }
		, { 1 , 0 , false }
		, { 2 , 0 , false }
	};
	bool ans = true;

	while( ctx->keepon )
	{
		uint64_t pwd[8];
		//	fresh nonce per run: the verdict must not depend on one pwd draw
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );

		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			struct result result = { i , 0 , true };
			const struct result res = eval_message_tampering( ctx , param , pwd , result );

			if( res.rc )
				trace_fmt( " %s: all bits flipped prevent a deserialization " , cipher_names[i] );
			else
				trace_fmt( " %s: the following flipped bits allowed deserialization " , cipher_names[i] );

			di_end_eval( i , ctx , res.rc );

			//	the surviving-flip count accumulates across iterations (DISPLAY)
			results[i].nr_bits += res.nr_bits;
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too
		}
	}

	FILE *fd = fopen( DI_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		char tmp2[20] = { 0 };
		fprintf( fd , "------\n %-20.20s | %10s | %-15s\n" , ctx->label , "#bits" , "Status" );
		fprintf( fd , " ---------------------|-%10.10s-|-%13s\n" , "----------" , "---------------" );

		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
			fprintf( fd , " %20s | % 10zd | %s\n"
				, cipher_names[i] , results[i].nr_bits
				, di_passed( i , ctx ) ? "PASS" : "**FAIL"
			);
		fclose( fd );
	}
	return ans;
}
