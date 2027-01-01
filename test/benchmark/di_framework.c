/**
 *  PROJECT Shangri-La Network
 *    @file di_framework.c
 *   @brief DESIGN-IMPLEMENTATION TEST FRAMEWORK — implementation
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
	DESIGN-IMPLEMENTATION TEST FRAMEWORK — implementation

	This module owns the two-buffer state machine and the verdict bookkeeping; its contract with the suites has two clauses. 
	First, di_end_eval() counts MEASUREMENTS (cipher verdicts) — a harness fault, whether a mis-wired suite, a vacuous comparison or a missing printf argument, must NEVER reach it: 
	it belongs in the suite's own rc gates before the call, or it poisons the aggregate verdict. Second, the CRC guards (_crc1/_crc2) make repeated encodes of unchanged inputs free — 
	a suite that needs a real second encode must change text, pwd or cipher, and never rely on a buffer copy to force the run.
 */

#include "benchmark.h"

 /*	buffer slack per plaintext: 256 bytes for stream ciphers that read past the input, plus 256 margin — every text/enc_text buffer is sized msg_size + this constant */
#define ROUNDUP_BYTES	512

	 /*-------------------------------------------------------------------------------------	LOCAL TYPES	*/
struct _di_context
{
	char *label;	//	points to eval.name (static string) — NOT owned, never freed
	/*	framework-side continue flag: di_end_eval refreshes it (check_keepon keeps the run alive while any FENECS-family cipher is short of its budget); suites may force false to stop early */
	bool keepon;
	size_t num_tests;	//	per-cipher iteration budget (the _ci_lower denominator); 0 if duplicated
	size_t num_bytes;	//	actual input size of THIS plaintext — set by di_gen_input (hooks may return less)

	size_t hdr_len;		//	length of the serialized FENECS header (CRC64 region) — set by di_serialize only
	uint8_t *text;		//	current plaintext, _max_num_bytes bytes
	uint8_t *enc_text;	//	current ciphertext, _max_num_bytes bytes
	size_t enc_len;		//	real ciphertext length of enc_text (== _max_num_bytes until the first encode1)

	uint8_t *text2;		//	secondary plaintext — allocated by di_duplicate_input() on first use
	uint8_t *enc_text2;	//	secondary ciphertext — allocated by di_duplicate_input() on first use
	size_t enc_len2;	//	real ciphertext length of enc_text2; 0 = stale (text2 changed, not yet encoded)

	size_t total_bits;	//	bits of the LAST encode1 output (enc_len * 8) — suites derive from it

	bool (*specific_gen_input)(uint8_t *const test , const size_t num_bytes);
	//	input override hook; NULL = default generator (see di_gen_input)

/*	buffer size = num_bytes + ROUNDUP_BYTES: 256 bytes of slack for stream ciphers that read past the input, plus 256 margin — sized once at di_start, never regrown */
	size_t _max_num_bytes;

	/*	primary guard: crc(text) ^ crc(pwd) ^ crc(cipher) stored after the last encode1; 0 forces the next encode1. Zeroed by di_gen_input(); the buffer CONTENT never touches it. */
	uint64_t _crc1;

	/*	secondary guard: crc(text2) ^ crc(pwd) ^ crc(cipher) stored after the last encode2; 0 forces the next encode2. 
		Zeroed by di_gen_input() and di_duplicate_input(); the buffer CONTENT never touches it — a memcpy into enc_text2 does not invalidate this guard (the di_09 lesson).
		NOTE (verify before merge): the uploaded copy carries a fragment here mentioning a "budget guard in di_encode" — no such guard exists in the version below; see the flag in the cover text. 
	*/
	uint64_t _crc2;

	double _alpha;	//	per-iteration significance (copy of param.alpha)
	 /*	3-sigma lower bound on the PASS proportion: (1 - _alpha) - 3 * sqrt((1 - _alpha) * _alpha / num_tests). 
		KNOWN CAVEAT: at num_tests <= 4 the floor() threshold degenerates (n = 2 tolerates 1 FAIL out of 2 = 50%), so smoke-depth verdicts rest on the per-iteration gates. 
	*/
	double _ci_lower;

	int _count_eval[NUM_CIPHER];	//	iterations evaluated per cipher (index = cipher_types order)
	int _count_passed[NUM_CIPHER];	//	iterations that passed their per-iteration gates

	char _processing[20];	//	live progress cell, painted by di_processing(); keep strings short

	 /*	line being repainted — reset_print_line writes here once and draws it in place with a backspace rewind (fputs + one '\b' per character) */
	char _buffer[BUFSIZ];

	bool _eval_successful;	//	suite-level verdict: false once ANY cipher measurement failed
	char *_result_str;		//	optional PASS/FAIL suffix override (di_force_result_string)
};

/*-------------------------------------------------------------------------------------	LOCAL VARIABLES	*/
/*	di_gen_input call count: drives the 1-in-3 balanced-input rotation — 
	every third sample is generated with equal 0/1 density instead of plain fill_random, so a biased upstream generator cannot drift the byte statistics the suites measure against 
*/
static int counter = 0;

/*-------------------------------------------------------------------------------------	LOCAL METHODS	*/
/*	One verdict cell, "passed / evaluated". A '*' prefix marks a cell whose PASS proportion already sits below the CI floor — this is the live warning the final di_end() row later confirms or refutes. */
static inline void append_cell( struct _di_context *ctx , const int i )
{
	char tmp[20] = { 0 };
	if( ctx->_count_eval[i] > 0 && ctx->_count_passed[i] < floor( ctx->_ci_lower * ctx->_count_eval[i] ) )
		sprintf( tmp , "*% 3d / % 3d*" , ctx->_count_passed[i] , ctx->_count_eval[i] );
	else
		sprintf( tmp , "% 3d / % 3d " , ctx->_count_passed[i] , ctx->_count_eval[i] );

	sprintf( ctx->_buffer + strlen( ctx->_buffer ) , "| % 15s " , tmp );
}

/*	Rebuild the progress line — label, size cell, processing cell and verdict cells 0..tocell — then draw it in place with a backspace rewind (fputs + one '\b' per character). 
	Called after every di_end_eval and on suite start, so the terminal row stays live. 
*/
static void reset_print_line( struct _di_context *const ctx , const int tocell )
{
	char sz[24] = { 0 } , tmp[50] = { 0 };

	char tmp2[20] = { 0 };
	if( ctx->_max_num_bytes - ROUNDUP_BYTES < 1024 )
		sprintf( tmp2 , "(%d - %dB)" , (int)ctx->num_tests , (int)ctx->_max_num_bytes - ROUNDUP_BYTES );
	else if( ctx->_max_num_bytes < 1024 * 1024 )
		sprintf( tmp2 , "(%d - %dKB)" , (int)ctx->num_tests , (int)((ctx->_max_num_bytes + 1023 - ROUNDUP_BYTES) / 1024) );
	else
		sprintf( tmp2 , "(%d - %.1fMB)" , (int)ctx->num_tests , (double)(ctx->_max_num_bytes - ROUNDUP_BYTES) / (1024.0 * 1024.0) );
	sprintf( tmp , "%-30.30s %14.14s" , ctx->label , tmp2 );

	memset( ctx->_buffer , 0 , sizeof( ctx->_buffer ) );
	sprintf( ctx->_buffer , " %s | % 15s " , tmp , ctx->_processing );

	for( int i = 0 ; i <= tocell ; i++ )
		append_cell( ctx , i );

	fputs( ctx->_buffer , stdout );
	for( int j = 0 ; j < (int)strlen( ctx->_buffer ) ; j++ )
		putchar( '\b' );
}

/*	Repaint with a single verdict cell — used before the first encode, when no verdict cells exist yet 	(cells 0..0 renders cell 0 empty). Same in-place draw as reset_print_line. */
static void di_repaint( struct _di_context *const ctx )
{
	reset_print_line( ctx , 0 );

	fputs( ctx->_buffer , stdout );
	for( int j = 0 ; j < (int)strlen( ctx->_buffer ) ; j++ )
		putchar( '\b' );
}

/*	keepon stays true while ANY FENECS-family cipher is short of its iteration budget — the while-loop in each suite therefore iterates until every cipher has completed num_tests measured iterations. 
	Controls never take part in this loop; their dispatch is enforced at the call sites, not here. 
*/
static inline bool check_keepon( const struct _di_context *const ctx )
{
	bool	keepon = false;
	for( int i = 0 ; !keepon && i < NR_FENECS_MODEL ; i++ )
	{
		if( ctx->_count_eval[i] < ctx->num_tests )
		{
			keepon = true;
			break;
		}
	}
	return keepon;
}

/*-------------------------------------------------------------------------------------	EXPORTED METHODS	*/
/*	Allocate and initialize one suite run: buffers sized (ms + ROUNDUP_BYTES), zeroed guards and statistics, the CI threshold from param.
	Alpha, the live progress row and the trace header. 
	Calloc is deliberate — every field starts at its "unset" value: enc_len 0, guards 0 (so the first encode always runs) and text2/enc_text2 NULL until di_duplicate_input() creates them. 
*/
struct di_context *di_start( const struct di_params param , const struct di_eval eval , const size_t ms , const size_t iterations )
{
	struct _di_context *const ctx = (struct _di_context *)calloc( 1 , sizeof( struct _di_context ) );
	if( ctx != NULL )
	{
		ctx->num_bytes = ms;
		ctx->_max_num_bytes = ms + ROUNDUP_BYTES;
		ctx->num_tests = iterations;

		ctx->text = (uint8_t *)malloc( ctx->_max_num_bytes );
		ctx->enc_text = (uint8_t *)malloc( ctx->_max_num_bytes );

		ctx->_alpha = param.alpha;
		ctx->_ci_lower = (1.0 - ctx->_alpha) - 3.0 * sqrt( (1.0 - ctx->_alpha) * ctx->_alpha / (double)ctx->num_tests );
		ctx->label = (char *)(eval.name);
		ctx->keepon = true;
		ctx->_eval_successful = true;
		for( int i = 0 ; i < NUM_CIPHER ; i++ )
			ctx->_count_eval[i] = ctx->_count_passed[i] = 0;

		reset_print_line( ctx , 0 );
		trace_fmt( "\n%s" , ctx->label );
	}
	return (struct di_context *)ctx;
}

/*	Produce a fresh plaintext of msg_size bytes into ctx->text — random by default, or through the specific_gen_input hook when a suite installs one (pattern suites: all-repeat, periods, zeros).
	Side effects every suite relies on: both guards go to 0 so the next di_encode runs BOTH encoders, enc_len and enc_len2 go to 0 so both ciphertexts are marked stale, 
	and every third call swaps fill_random for generate_balanced_input (equal 0/1 density) so a biased generator upstream cannot drift the byte statistics the suites measure against. 
*/
void di_gen_input( const struct di_context *const context , const size_t msg_size )
{
	struct _di_context *ctx = (struct _di_context *)context;

	static size_t count = 0;
	ctx->total_bits = ctx->enc_len2 = ctx->enc_len = 0;
	ctx->_crc1 = ctx->_crc2 = 0;
	if( context->label != NULL )
		reset_print_line( ctx , 0 );
	ctx->num_bytes = msg_size;
	memset( ctx->text , 0 , ctx->_max_num_bytes );
	if( count++ % 3 == 0 )
		generate_balanced_input( ctx->text , ctx->num_bytes );
	else
		fill_random( ctx->text , ctx->num_bytes );
}

/*	Primary encoder. Re-encodes ONLY when the guard misses: _crc1 == 0 (forced — gen/duplicate reset it) or (crc(text) ^ crc(pwd)) ^ crc(cipher) differs from the stored value. 
	On a hit it returns immediately and enc_text keeps the previous ciphertext. 
	This skip is both the mechanism di_09's stage 1 exploits and the trap any "encode twice" suite must route around — change an input, never rely on a buffer copy. 
*/
bool di_encode1( const uint32_t cipher , const struct di_context *const context , const uint64_t pwd[8] )
{
	bool ans = false;

	struct _di_context *ctx = (struct _di_context *)context;

	const uint64_t crc_pwd = crc64( &pwd[0] , sizeof( uint64_t ) * 8 );
	const uint64_t crc_cipher = crc64( &cipher , sizeof( cipher ) );
	const uint64_t crc_text = crc64( context->text , context->num_bytes ) ^ crc_pwd;

	if( ctx->_crc1 == 0 || (crc_text ^ crc_cipher) != ctx->_crc1 )
	{
		ctx->enc_len = ctx->_max_num_bytes;
		memset( ctx->enc_text , 0 , ctx->enc_len );
		RC_HANDLE rc = fenecs_encrypt( cipher_types[cipher] , pwd , ctx->text , ctx->num_bytes , ctx->enc_text , &ctx->enc_len );
		assert( RC_SUCCESS( rc ) );
		ctx->total_bits = ctx->enc_len * 8;
		ctx->_crc1 = crc_text ^ crc_cipher;
		ans = true;
	}
	return ans;
}

/*	Secondary encoder — same guard logic as di_encode1, keyed on text2, and INDEPENDENT of encode1:
	changing pwd (or text2) between the two calls guarantees this one runs even when encode1 skipped.
	This independence is what stage 2 of di_09 and both stages of di_10 build on. 
*/
bool di_encode2( const uint32_t cipher , const struct di_context *const context , const uint64_t pwd[8] )
{
	bool ans = false;

	struct _di_context *ctx = (struct _di_context *)context;

	const uint64_t crc_pwd = crc64( &pwd[0] , sizeof( uint64_t ) * 8 );
	const uint64_t crc_cipher = crc64( &cipher , sizeof( cipher ) );
	const uint64_t crc_text2 = crc64( context->text2 , context->num_bytes ) ^ crc_pwd;

	if( ctx->_crc2 == 0 || (crc_text2 ^ crc_cipher) != ctx->_crc2 )
	{
		ctx->enc_len2 = ctx->_max_num_bytes;
		memset( ctx->enc_text2 , 0 , ctx->enc_len2 );
		RC_HANDLE rc = fenecs_encrypt( cipher_types[cipher] , pwd , ctx->text2 , ctx->num_bytes , ctx->enc_text2 , &ctx->enc_len2 );
		assert( RC_SUCCESS( rc ) );
		ctx->_crc2 = crc_text2 ^ crc_cipher;
		ans = true;
	}
	return ans;
}

/*	Drive both encoders: encode1 always; encode2 only when the secondary plaintext pair exists. 
	After a fresh di_gen_input + di_duplicate_input this single call yields TWO independent encryptions of the SAME plaintext under the SAME pwd — 
	enc_text and enc_text2 — exactly the pair di_09's stage 1 compares. 
	Each encoder still re-encodes only when its guard misses; see the file header. 
*/
bool di_encode( const uint32_t cipher , const struct di_context *const context , const uint64_t pwd[8] )
{
	struct _di_context *ctx = (struct _di_context *)context;

	bool ans = di_encode1( cipher , context , pwd );
	if( context->text2 != NULL )
		ans |= di_encode2( cipher , context , pwd );
	return ans;
}

/*	Serialize-encrypt text2 into enc_text2 as a full FENECS object (header + ciphertext), recording hdr_len = header length only. 
	The tampering suites sweep this object bit by bit (di_01 over the header, di_02 over the body); the size-tolerance suite reads hdr_len as the region the parser must consume exactly. 
	Returns false when the secondary pair is missing or the serializer reported no header. 
*/
bool di_serialize( const uint32_t cipher , const struct di_context *const context , const uint64_t pwd[8] )
{
	if( di_duplicate_input( context ) )
	{
		struct _di_context *ctx = (struct _di_context *)context;
		ctx->enc_len2 = ctx->_max_num_bytes;
		ctx->hdr_len = fenecs_encrypt_serialize( cipher_types[cipher] , pwd , ctx->text2 , ctx->num_bytes , ctx->enc_text2 , &ctx->enc_len2 );
		return ctx->hdr_len > 0;
	}
	return false;
}

/*	Deserialize-decrypt enc_text2 back into text2. 
	Requires the secondary pair and enc_text2 holding a serialized object at least as long as the last ciphertext (enc_len2 >= enc_len); 
	this is the decrypt leg of the size-tolerance suite's in-memory round trip and the gate di_01/di_02 flip against. 
*/
bool di_deserialize( const struct di_context *const context , const uint64_t pwd[8] )
{
	struct _di_context *ctx = (struct _di_context *)context;
	if( ctx->text2 != NULL && ctx->enc_len2 >= ctx->enc_len )
	{
		size_t len = ctx->_max_num_bytes;
		return fenecs_deserialize_decrypt( ctx->enc_text2 , pwd , ctx->text2 , &len );
	}
	return false;
}

/*	Copy text -> text2 and (re)allocate/zero enc_text2; enc_len2 goes to 0, marking the old enc_text2 stale. 
	NOTE: this call resets NEITHER guard by itself — _crc1 stays (text is untouched) and 
		_crc2 stays until the next encode2 sees a changed text2 CRC or a fresh di_gen_input zeroes both. 
	The allocation error path frees text2 before returning false, so the pair never half-exists. 
*/
bool di_duplicate_input( const struct di_context *const context )
{
	bool ans = false;
	struct _di_context *ctx = (struct _di_context *)context;
	if( ctx->text != NULL )
	{
		ctx->enc_len2 = 0;				/* text2 about to change: stale */

		if( ctx->text2 == NULL )
			ctx->text2 = (uint8_t *)malloc( ctx->_max_num_bytes );
		if( ctx->text2 != NULL )
		{
			memset( ctx->text2 , 0 , ctx->_max_num_bytes );
			memcpy( ctx->text2 , ctx->text , ctx->num_bytes );

			if( ctx->enc_text2 == NULL )
				ctx->enc_text2 = (uint8_t *)malloc( ctx->_max_num_bytes );
			if( ctx->enc_text2 != NULL )
			{
				memset( ctx->enc_text2 , 0 , ctx->_max_num_bytes );
				ans = true;
			}
			else
				free( ctx->text2 );
		}
	}
	return ans;
}

/*	Fresh context with its OWN text/enc_text pair — an independent encode space for suites that must hold a second ciphertext alive while the primary context keeps encoding (the parallel-buffer pattern). 
	No secondary pair is allocated: di_duplicate_input on the clone starts from NULL. The caller frees the clone via di_end; num_tests == 0 suppresses its progress row. 
*/
struct di_context *di_duplicate_context( const struct di_context *const context )
{
	struct _di_context *ctx = (struct _di_context *)context;
	struct _di_context *ctx2 = (struct _di_context *)calloc( 1 , sizeof( struct _di_context ) );
	if( ctx2 != NULL )
	{
		ctx2->num_bytes = ctx->num_bytes;
		ctx2->_max_num_bytes = ctx->_max_num_bytes;

		ctx2->text = (uint8_t *)malloc( ctx2->_max_num_bytes );
		if( ctx2->text == NULL )
		{
			free( ctx2 );
			ctx2 = NULL;
		}
		else
		{
			ctx2->enc_text = (uint8_t *)malloc( ctx2->_max_num_bytes );
			if( ctx2->enc_text == NULL )
			{
				free( ctx2->text );
				free( ctx2 );
				ctx2 = NULL;
			}
		}
	}
	return (struct di_context *)ctx2;
}

/*	Paint the live progress cell; suites call it once per sample with a short display string (the format_size output). Overwrites _processing[20], so longer strings are truncated — keep it short. */
void di_processing( const struct di_context *const context , const char *const str )
{
	struct _di_context *ctx = (struct _di_context *)context;
	strcpy( ctx->_processing , str );
}

/*	Aggregate verdict for one cipher: PASS iff the observed PASS count meets the _ci_lower floor. 
	KNOWN CAVEAT: at small num_tests the floor degenerates (n = 1 gives 0 — unconditional PASS), so smoke-depth verdicts rest on the per-iteration gates the suites carry in their own rc; 
		the smoke tables should always be read together with those gates. 
*/
bool di_passed( const uint32_t cipher , const struct di_context *const context )
{
	struct _di_context *ctx = (struct _di_context *)context;
	const double _alpha = floor( ctx->_ci_lower * ctx->_count_eval[cipher] );
	return ctx->_count_eval[cipher] > 0 && ctx->_count_passed[cipher] >= _alpha;
}

/*	Record one iteration's verdict: PASS raises _count_passed, FAIL does not — BOTH raise _count_eval, because a FAIL is a measurement, not noise. 
	HARNESS FAULTS must not reach here (see the file header): they belong in the suite's own rc gates before this call. 
	Then repaint the row (cells 0..cipher refreshed) and refresh keepon. 
	The suite prints its statistics line WITHOUT a trailing newline — this function appends " -> PASS/FAIL\n" to that same line, so suites must not print their own suffix. 
*/
void di_end_eval( const uint32_t cipher , const struct di_context *const context , const bool success )
{
	struct _di_context *ctx = (struct _di_context *)context;
	if( success )
	{
		ctx->_count_passed[cipher] += 1;
		trace_fmt( " -> %s\n" , ctx->_result_str != NULL ? ctx->_result_str : "PASS" );
	}
	else
	{
		trace_fmt( " -> %s\n" , ctx->_result_str != NULL ? ctx->_result_str : "FAIL" );
		/*	every cipher reaching this path is under evaluation — the FENECS family; controls never call di_end_eval, that is enforced at dispatch, not here. A FAIL is therefore always a measurement:
			it lowers the aggregate and is never retried, absorbed or explained away in this layer. 
		*/
		ctx->_eval_successful = false;
	}
	ctx->_count_eval[cipher] += 1;

	reset_print_line( ctx , cipher );
	ctx->keepon = check_keepon( ctx );
}

/*	Suite teardown: final progress row (only when a budget was actually run — duplicated contexts and zero-budget calls skip the repaint), 
	free everything including both secondary buffers (free(NULL) isa no-op), and return the suite-level verdict accumulated by di_end_eval. 
*/
bool di_end( const struct di_context *const context )
{
	struct _di_context *ctx = (struct _di_context *)context;

	bool ans = ctx->_eval_successful;
	if( context->num_tests != 0 )
	{
		memset( ctx->_processing , 0 , sizeof( ctx->_processing ) );
		reset_print_line( ctx , 2 );
		printf( "%s| %s\n" , ctx->_buffer , ans ? "PASS" : "**FAIL" );
	}
	free( ctx->enc_text );
	free( ctx->text );
	free( ctx->enc_text2 );
	free( ctx->text2 );
	free( ctx );
	return ans;
}

/*	Install a custom PASS/FAIL suffix for di_end_eval's trace output (e.g. a named verdict instead of the default token); NULL restores the default. */
void di_force_result_string( const struct di_context *const context , const char *const default_result )
{
	struct _di_context *ctx = (struct _di_context *)context;
	ctx->_result_str = (char *)default_result;
}
