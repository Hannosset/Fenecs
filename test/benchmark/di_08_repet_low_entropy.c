/**
 *  PROJECT Shangri-La Network
 *    @file di_08_repet_low_entropy.c
 *   @brief SUITE 8 — LOW ENTROPY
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
	SUITE 8 — LOW ENTROPY

	Four probes, all built on an all-zero base (the input hook zeroes the
	message), each followed by a block_unicity scan of the ciphertext:

	  all-0    — the whole message is zero: maximum repetition, minimum entropy. Any constant sub-layer collapses blocks to identical ciphertext.
	  cycle 3  — every 3rd byte flipped: the block contents now differ, but the SPARSE structure repeats every 3 bytes — a cipher that only digests byte offsets could echo that structure.
	  cycle 5  — same with every 5th byte.
	  rot      — every byte XORed with a rotating single-bit pattern (bitflip[k % 7]): a 7-byte spatial period with changing bit positions — the strongest of the four probes.

	"cycle" here names the FLIP SPACING in the plaintext, not a cipher state period (the state-period probes are suites 5–7).

	Verdict: per-iteration rc — all four scans must return 0.
 */

#include "benchmark.h"
 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;
	size_t dup_all_0[MAX_SIZE_ARR];		//	probe 1: first duplicate block, all-zero plaintext
	size_t dup_cycle_3[MAX_SIZE_ARR];	//	probe 2: same, zeros + flips every 3rd byte
	size_t dup_cycle_5[MAX_SIZE_ARR];	//	probe 3: same, zeros + flips every 5th byte
	size_t dup_rot[MAX_SIZE_ARR];		//	probe 4: same, zeros + rotating-bit XOR pattern
	bool rc;			/* per-iteration verdict: all four statistics under the gate */
};
//	-------------------------------------------------------------------------------------	LOCAL VARIABLES
/**
 *  The eight single-bit patterns ? used only by the rot probe (bit position rotates with a 7-byte spatial period).
 */
static const uint8_t bitflip[] = { 0x01, 0x02, 0x04, 0x08 , 0x10, 0x20, 0x40 , 0x80 };
//	-------------------------------------------------------------------------------------	LOCAL INLINE
static inline void trace_header( struct di_context *const ctx , const struct di_params param )
{
	/**
	 *  Header prints before the first di_gen_input: ctx->num_bytes is not valid yet.
	 */
	trace_fmt( "\n all-zero message, then sparse flips every 3rd/5th byte, then a rotating-bit pattern: near-identical blocks must not collapse to identical ciphertext\n" );
}
//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
/**
 *  Input hook: the all-zero message is the low-entropy base every probe starts from; the probes then add sparse structure on top.
 */
static bool gen_zero_message( uint8_t *const text , const size_t n )
{
	memset( text , 0 , n );
	return true;
}
/**
 *  One eval pass, four probes per size rung. Each probe either re-flips the current text or re-generates (both miss the guard, so every encode RUNS).
 *  All four scan for duplicate aligned ciphertext blocks.
 */
static struct result eval_repet_low_entropy( struct di_context *const ctx , const struct di_params param , const uint64_t pwd[8] , struct result results )
{
	results.rc = true;
	for( int i = 0 ; i < MAX_SIZE_ARR ; i++ )
	{
		const size_t lrfbb = 2 * get_feistel_block_byte( param.msg_size[i] );
		char tmp[20];
		di_processing( ctx , format_size( param.msg_size[i] , tmp , sizeof( tmp ) ) );

		//	probe 1: the pristine all-zero message.
		di_gen_input( ctx , param.msg_size[i] );
		di_encode( results.cipher , ctx , pwd );
		results.dup_all_0[i] = block_unicity( ctx->enc_text , ctx->enc_len , lrfbb );
		results.rc &= results.dup_all_0[i] == 0;

		/**
		 *  probe 2: flips every 3rd byte of the SAME zero text ? the guard misses (text changed), so this encode runs.
		 */
		for( size_t k = 0 ; k < param.msg_size[i] ; k += 3 )
			ctx->text[k] ^= 0x01;
		di_encode( results.cipher , ctx , pwd );
		results.dup_cycle_3[i] = block_unicity( ctx->enc_text , ctx->enc_len , lrfbb );
		results.rc &= results.dup_cycle_3[i] == 0;

		/**
		 *  probes 3 and 4 start from a FRESH zero message (di_gen_input resets the guards), so their encodes run unconditionally.
		 */
		di_gen_input( ctx , param.msg_size[i] );
		for( size_t k = 0 ; k < param.msg_size[i] ; k += 5 )
			ctx->text[k] ^= 0x01;
		di_encode( results.cipher , ctx , pwd );
		results.dup_cycle_5[i] = block_unicity( ctx->enc_text , ctx->enc_len , lrfbb );
		results.rc &= results.dup_cycle_5[i] == 0;

		di_gen_input( ctx , param.msg_size[i] );
		for( size_t k = 0 ; k < param.msg_size[i] ; k++ )
			ctx->text[k] ^= bitflip[k % 7];
		di_encode( results.cipher , ctx , pwd );
		results.dup_rot[i] = block_unicity( ctx->enc_text , ctx->enc_len , lrfbb );
		results.rc &= results.dup_rot[i] == 0;
	}
	return results;
}
//	-------------------------------------------------------------------------------------	API
bool di_eval_repet_low_entropy( struct di_context *const ctx , const struct di_params param )
{
	struct result results[] =
	{
		  { 0 , { 0 } , { 0 } , { 0 } , { 0 } , true }
		, { 1 , { 0 } , { 0 } , { 0 } , { 0 } , true }
		, { 2 , { 0 } , { 0 } , { 0 } , { 0 } , true }
	};
	bool ans = true;

	/**
	 *  Input override for this suite only (set before the header: both are one-time, order is cosmetic ? normalized here for readability).
	 */
	ctx->specific_gen_input = gen_zero_message;
	trace_header( ctx , param );

	while( ctx->keepon )
	{
		uint64_t pwd[8];
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );  // fresh nonce per run: several pwd draws, so one coincidental block match cannot mask a real one

		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			struct result result = { i , { 0 } , { 0 } , { 0 } , { 0 } , true };
			const struct result res = eval_repet_low_entropy( ctx , param , pwd , result );

			if( res.rc )
				trace_fmt( " %s: all blocks are different" , cipher_names[i] );
			else
				trace_fmt( " %s: at least one block identical" , cipher_names[i] );

			di_end_eval( i , ctx , res.rc );

			if( res.rc == false )
			{
				/**
				 *  Localize: which probe produced the duplicate, at which size. Five specifiers, five arguments ? verified intact.
				 */
				trace_fmt( "\t%10s | %8s | %8s | %8s | %8s\n" , "size" , "all 0" , "cycle 3" , "cycle 5" , "rot" );
				trace_fmt( "\t%10s-|-%8s-|-%8s-|-%8s-|-%8s\n" , "----------" , "--------" , "--------" , "--------" , "--------" );
				for( int k = 0 ; k < MAX_SIZE_ARR ; k++ )
				{
					char tmp[10] = { 0 };
					format_size( param.msg_size[k] , tmp , sizeof( tmp ) );
					char tmp2[10] = { 0 };
					format_thsep( res.dup_all_0[k] , tmp2 , sizeof( tmp2 ) );
					char tmp3[10] = { 0 };
					format_thsep( res.dup_cycle_3[k] , tmp3 , sizeof( tmp3 ) );
					char tmp4[10] = { 0 };
					format_thsep( res.dup_cycle_5[k] , tmp4 , sizeof( tmp4 ) );
					char tmp5[10] = { 0 };
					format_thsep( res.dup_rot[k] , tmp5 , sizeof( tmp5 ) );
					trace_fmt( "\t%10s | % 8.8s | % 8.8s | % 8.8s | % 8.8s\n" , tmp , tmp2 , tmp3 , tmp4 , tmp5 );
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
		fprintf( fd , " ----------------------------------------------|-%13s\n" , "---------------" );

		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
			fprintf( fd , " %20s | %s\n" , cipher_names[i] , di_passed( i , ctx ) ? "PASS" : "**FAIL"
			);
		fclose( fd );
	}
	return ans;
}
