/**
 *  PROJECT Shangri-La Network
 *    @file di_03_size_tolerance.c
 *   @brief SUITE 3 — SIZE TOLERANCE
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
	SUITE 3 — SIZE TOLERANCE

	Round trip through a FILE (the in-memory di_serialize path is suites 1 and 2's territory): serialize,
	append garbage bytes to the file, reopen and deserialize. The parser must consume EXACTLY the declared length — 
	appended bytes are ignored, never pulled into the plaintext, and the recovered message must match the original byte-exact.

	Three probes per size rung: nominal (no garbage), +1 byte (the off-by-one case), and +2*FBB (a whole block of garbage). 
	temporal_rounding is forced to 0 so the serialized length stays deterministic across the three probes.

	Verdict: per-iteration rc over all three probes at every size rung.
	CAVEAT (pending): if serialize() itself fails, its column keeps its seeded true — a failed serialize currently reads as PASS (see the discrepancy list).
 */

#include "benchmark.h"
 //	-------------------------------------------------------------------------------------	MACRO DEFINITION
#define FILENAME	"serialized_buffer.bin"		//	scratch file for the round trip; removed at suite exit
//	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;
	bool rc;
	bool nominal[MAX_SIZE_ARR];		//	per-size verdict of the clean serialize/deserialize round trip
	bool add_1byte[MAX_SIZE_ARR];	//	per-size verdict with exactly one garbage byte appended
	bool add_2fbb[MAX_SIZE_ARR];	//	per-size verdict with 2*FBB garbage bytes appended
};
//	-------------------------------------------------------------------------------------	LOCAL VARIABLES
//	-------------------------------------------------------------------------------------	LOCAL INLINE
static inline void trace_header( struct di_context *const ctx , const struct di_params param )
{
}
/*	Write the current plaintext into FILENAME as a serialized FENECS object, optionally followed by append_bytes of garbage. 
	temporal_rounding is forced to 0 so the object length does not drift between probes. 
	The garbage is pseudo-random so the parser cannot mistake it for a structured extension of the object. 
	Returns false on any serialization failure — the CALLER decides whether that counts as a probe failure (today it does not; see the caveat in the file header). 
*/
static inline bool serialize( const uint32_t cipher , struct di_context *const ctx , const uint64_t pwd[8] , const size_t append_bytes )
{
	RC_HANDLE rc = RCT_ERROR;
	HFENECS hf = fenecs_create( cipher_types[cipher] );
	const uint32_t temporal_rounding = 0;
	fenecs_ioctl( hf , FNC_IOCTL_SET_ROUNDING , (void *)&temporal_rounding , sizeof( temporal_rounding ) );
	fenecs_read( hf , pwd , ctx->text , ctx->num_bytes );
	FILE *const fd = fopen( FILENAME , "wb" );
	if( fd != NULL )
	{
		rc = fenecs_serialize_file( hf , fd );
		for( int i = 0 ; i < append_bytes ; i++ )
		{
			uint8_t b = prng_next() % 256;
			fwrite( &b , sizeof( b ) , 1 , fd );
		}
		fclose( fd );
	}
	fenecs_close( &hf );
	return RC_SUCCESS( rc );
}
/*	Reopen FILENAME, deserialize and decrypt. The gate is two-fold: the recovered length must equal the ORIGINAL plaintext length 
	(a parser that consumed the garbage would return more) and the bytes must match the plaintext byte-exact — any deviation returns false. 
*/
static inline bool deserialize( struct di_context *const ctx , const uint64_t pwd[8] )
{
	bool ans = false;
	FILE *const fd = fopen( FILENAME , "rb" );
	if( fd != NULL )
	{
		HFENECS hf = fenecs_fopen( fd );
		fclose( fd );

		uint8_t *ptr = NULL;
		size_t len = 0;
		fenecs_write( hf , pwd , &ptr , &len );
		if( len == ctx->num_bytes )						//	length gate: garbage must not extend the plaintext
			ans = memcmp( ctx->text , ptr , len ) == 0;	//	content gate: the round trip must be byte-exact
		free( ptr );
		fenecs_close( &hf );
	}
	return ans;
}
//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
/*	Run the three probes — nominal / +1 byte / +2*FBB — at every size rung.
	NOTE: a false return from serialize() skips that column's update, and since the columns seed true a serialize failure currently reads as PASS; flagged in the discrepancy list, not changed here. 
*/
static struct result eval_size_tolerance( struct di_context *const ctx , const struct di_params param , const uint64_t pwd[8] , struct result results )
{
	for( int i = 0 ; i < MAX_SIZE_ARR ; i++ )
	{
		char tmp[20];
		di_processing( ctx , format_size( param.msg_size[i] , tmp , sizeof( tmp ) ) );
		di_gen_input( ctx , param.msg_size[i] );
		/*	round UP to a whole number of FENECS blocks: the garbage quantity of the third probe is measured in blocks of the ROUNDED length */
		const size_t num_bytes = FENECS_MIN_BLOCK * ((ctx->num_bytes + (FENECS_MIN_BLOCK - 1)) / FENECS_MIN_BLOCK);
		if( serialize( results.cipher , ctx , pwd , 0 ) )
			results.nominal[i] &= deserialize( ctx , pwd );
		if( serialize( results.cipher , ctx , pwd , 1 ) )
			results.add_1byte[i] &= deserialize( ctx , pwd );
		if( serialize( results.cipher , ctx , pwd , get_feistel_block_byte( num_bytes ) * 2 ) )
			results.add_2fbb[i] &= deserialize( ctx , pwd );

		results.rc = results.rc && results.nominal[i] && results.add_1byte[i] && results.add_2fbb[i];
	}
	remove( FILENAME );		//	no scratch file survives the suite — even on the PASS path
	return results;
}
//	-------------------------------------------------------------------------------------	API
bool di_eval_size_tolerance( struct di_context *const ctx , const struct di_params param )
{
	/*	columns seed TRUE: the &= semantics accumulate failures across iterations, so a probe column only turns false when it actually fails at least once */
	struct result results[] =
	{
		  { 0 , true , { true , true , true , true , true  , true , true } , { true , true , true , true , true  , true , true } , { true , true , true , true , true  , true , true } }
		, { 1 , true , { true , true , true , true , true  , true , true } , { true , true , true , true , true  , true , true } , { true , true , true , true , true  , true , true } }
		, { 2 , true , { true , true , true , true , true  , true , true } , { true , true , true , true , true  , true , true } , { true , true , true , true , true  , true , true } }
	};
	bool ans = true;

	trace_header( ctx , param );

	while( ctx->keepon )
	{
		uint64_t pwd[8];
		//	fresh nonce per run: the verdict must not depend on one pwd draw
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );

		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			struct result result = { i , true , { true , true , true , true , true  , true , true } , { true , true , true , true , true  , true , true } , { true , true , true , true , true  , true , true } };
			const struct result res = eval_size_tolerance( ctx , param , pwd , result );

			if( res.rc )
				trace_fmt( " %s: all the file serialization and deserialization not affected by excess of bytes" , cipher_names[i] );
			else
				trace_fmt( " %s: the following affected the deserialization" , cipher_names[i] );

			di_end_eval( i , ctx , res.rc );

			if( res.rc == false )
			{
				//	localize: which probe failed at which size — X marks the failures
				trace_fmt( "\t%10s | %10s | %10s | %10s\n" , "size" , "nominal" , "1 byte" , "2 . FBB" );
				trace_fmt( "\t%10s-|-%10s-|-%10s-|-%10s\n" , "----------" , "----------" , "----------" , "----------" );
				for( int k = 0 ; k < MAX_SIZE_ARR ; k++ )
				{
					char tmp[10] = { 0 };
					format_size( param.msg_size[k] , tmp , sizeof( tmp ) );
					trace_fmt( "\t%10s | %10s | %10s | %10s\n" , tmp
						, res.nominal[k] ? "V    " : "X    "
						, res.add_1byte[k] ? "V    " : "X    "
						, res.add_2fbb[k] ? "V    " : "X    " );
				}
			}
			//	aggregate: &= across iterations — one failure poisons the column
			results[i].rc &= res.rc;
			for( int k = 0 ; k < MAX_SIZE_ARR ; k++ )
			{
				results[i].nominal[k] &= res.nominal[k];
				results[i].add_1byte[k] &= res.add_1byte[k];
				results[i].add_2fbb[k] &= res.add_2fbb[k];
			}
			ans &= results[i].rc;		//	run-level verdict: a FAIL here must fail di_main's rc too
		}
	}

	FILE *fd = fopen( DI_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		char tmp2[20] = { 0 };
		fprintf( fd , "------\n %-20.20s | %10s | %10s | %10s | %-15s\n" , ctx->label , "nominal" , "1 byte" , "2 . FBB" , "Status" );
		fprintf( fd , " ---------------------|-%10s-|-%10s-|-%10s-|-%10s\n" , "----------" , "----------" , "----------" , "----------" );

		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{

			bool nominal = true;
			bool one_byte = true;
			bool two_fbb = true;
			for( int k = 0 ; k < MAX_SIZE_ARR ; k++ )
			{
				nominal &= results[i].nominal[k];
				one_byte &= results[i].add_1byte[k];
				two_fbb &= results[i].add_2fbb[k];

			}
			fprintf( fd , " %20s | %10s | %10s | %10s | %s\n"
				, cipher_names[i] , nominal ? "V    " : "X    " , one_byte ? "V    " : "X    " , two_fbb ? "V    " : "X    " , di_passed( i , ctx ) ? "PASS" : "**FAIL"
			);
		}
		fclose( fd );
	}
	return ans;
}
