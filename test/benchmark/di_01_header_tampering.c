/**
 *  PROJECT Shangri-La Network
 *    @file di_01_header_tampering.c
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
 /*	----------------------------------------------------------------------------------------------------
	SUITE 1 — HEADER TAMPERING

	Every single bit of the serialized FENECS header is flipped (8 flips per byte, restored after each
	attempt) and each damaged object is fed to the deserializer. The property under test: the header's
	integrity check must reject ANY single-bit corruption — a flip that still deserializes marks a header
	region the parser reads but does not verify.

	Verdict: per-iteration rc — no surviving flip is allowed; the report shows the number of surviving
	flips, which must stay 0. The flip sweep runs at every size rung, and since hdr_len is
	size-independent the sweep doubles as a consistency check that hdr_len never varies with the size.
 */

#include "benchmark.h"
 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;
	/*	bitmask of the flips that survived, indexed by header byte offset — CAPS hdr_len AT 256, an
		overflow past this bound would write past the array silently (see the discrepancy list) */
	uint8_t successful_flip[256];
	size_t nr_bits;		//	total number of flipped bits that still allowed deserialization (DISPLAY: expected 0)
	/*	per-iteration verdict: not a single flipped header bit may deserialize */
	bool rc;
};
//	-------------------------------------------------------------------------------------	LOCAL VARIABLES
/*	the eight single-bit patterns, one per bit position of a byte */
static const uint8_t bitflip[] = { 0x01, 0x02, 0x04, 0x08 , 0x10, 0x20, 0x40 , 0x80 };
//	-------------------------------------------------------------------------------------	LOCAL INLINE
//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
/*	Sweep every bit of every header byte of a freshly serialized object. di_gen_input resets both guards
	and produces a fresh random plaintext; di_serialize duplicates it and fills enc_text2 with the full
	FENECS object (hdr_len = header region only). Each flip is reverted before the next attempt, so every
	probe starts from an intact object. */
static struct result eval_header_tampering( struct di_context *const ctx , const struct di_params param , const uint64_t pwd[8] , struct result results )
{
	for( int i = 0 ; i < sizeof( param.msg_size ) / sizeof( param.msg_size[0] ) ; i++ )
	{
		char tmp[20];
		di_processing( ctx , format_size( param.msg_size[i] , tmp , sizeof( tmp ) ) );
		di_gen_input( ctx , param.msg_size[i] );
		di_serialize( results.cipher , ctx , pwd );
		//	only the header region — byte flips past hdr_len belong to suite 2
		for( int j = 0 ; j < ctx->hdr_len ; j++ )
		{
			for( int k = 0 ; k < sizeof( bitflip ) / sizeof( bitflip[0] ) ; k++ )
			{
				ctx->enc_text2[j] ^= bitflip[k];
				if( di_deserialize( ctx , pwd ) )		//	a corrupted header must NOT deserialize
				{
					results.successful_flip[j] |= bitflip[k];	//	remember WHERE it survived, for the FAIL trace
					results.nr_bits += 1;
					results.rc = false;
				}
				ctx->enc_text2[j] ^= bitflip[k];		//	restore — every probe sees an intact object
			}
		}
	}
	return results;
}
//	-------------------------------------------------------------------------------------	API
bool di_eval_header_tampering( struct di_context *const ctx , const struct di_params param )
{
	struct result results[] =
	{
		  { 0 , { 0 } , 0 , false }
		, { 1 , { 0 } , 0 , false }
		, { 2 , { 0 } , 0 , false }
	};
	bool ans = true;

	/*	Smoke depth runs 1 iteration per cipher, and di_passed's floor degenerates to 0 at n = 1 — the
		run-level verdict (ans) is what actually catches a smoke-depth failure here. */
	uint16_t count = 0;		//	DEAD: di_end_eval drives keepon; count is never read (pending removal)
	while( ctx->keepon )
	{
		uint64_t pwd[8];
		//	fresh nonce per run: the verdict must not depend on one pwd draw
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );

		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			struct result result = { i , { 0 } , 0 , true };
			const struct result res = eval_header_tampering( ctx , param , pwd , result );

			if( res.rc )
				trace_fmt( " %s: all bits flipped prevent a deserialization " , cipher_names[i] );
			else
				trace_fmt( " %s: the following flipped bits allowed deserialization " , cipher_names[i] );

			count += 1;
			di_end_eval( i , ctx , res.rc );

			if( !res.rc )
			{
				ans = false;
				//	localize the survivors: offset + bit positions, so the failing header field is readable straight from the trace
				for( int j = 0 ; j < sizeof( res.successful_flip ) ; j++ )
				{
					if( res.successful_flip[j] != 0 )
					{
						trace_fmt( "\n    byte %d: bits " , j );
						for( int k = 0 ; k < sizeof( bitflip ) / sizeof( bitflip[0] ) ; k++ )
							if( (res.successful_flip[j] & bitflip[k]) != 0 )
								trace_fmt( "%d " , k );
					}
				}
				trace_fmt( "\n" );
			}
			/*	only the surviving-flip COUNT accumulates across iterations; successful_flip stays
				per-iteration — the trace localizes the current failure, not the union of all failures */
			results[i].nr_bits += res.nr_bits;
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
