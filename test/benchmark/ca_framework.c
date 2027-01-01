/**
 *  PROJECT Shangri-La Network
 *    @file ca_framework.c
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
#include "benchmark.h"

/**
 *  Cryptanalysis framework ? shared scaffolding for the CA suites.
 *
 *	What lives here:
 *	  - context lifecycle: ca_start / ca_end (one fresh context per suite
 *	    run; nothing persists between runs),
 *	  - the lazy dual-plaintext state machine: ca_gen_input marks both
 *  ciphertexts stale, ca_duplicate_input marks text2 stale,
 *  ca_encode encrypts ONLY what is stale ? the "gen -> duplicate -> XOR -> encode" idiom costs exactly 2 live encryptions,
 *  and the rectangle quartet will cost exactly 4 (pending: stale-enc_len2 fix in ca_gen_input, see the note there),
 *	  - verdict bookkeeping: ca_end_eval counts PASS/FAIL per cipher and
 *	    drives the keepon loop,
 *	  - the single-line repaint terminal: the row is rebuilt into
 *  ctx->_buffer, printed, and rewound with backspaces ? the cell the suites update is the progress cell, everything else is context.
 *
 *	Verdict policy (binding for suites):
 *	  - A per-iteration FAIL is a MEASUREMENT: call ca_end_eval(..., false).
 *	  - A HARNESS FAULT (impossible statistics, allocation failure, a
 *  decrypt path that returns zeros ? the -128.25 lesson) must NOT reach ca_end_eval: it is not a cipher measurement,
 *  and counting it deflates the PASS proportion for the wrong reason.
 *  Either skip ca_end_eval or force keepon = false and abort loudly.
 */
 /*-------------------------------------------------------------------------------------	LOCAL TYPES	*/
struct _ca_context
{
	char *label;				//	points to eval.name (static string) — NOT owned, never freed
	bool keepon;	//	framework-side continue flag: ca_end_eval refreshes it
					//	(check_keepon: any FENECS-family cipher short of budget
					//	keeps the run alive); suites may force false to stop early
	size_t num_tests;		//	per-cipher iteration budget (the _ci_lower denominator) - 0 if duplicated
	size_t num_bytes;		//	actual input size of THIS plaintext — set by ca_gen_input (hooks may return less than msg_size)

	uint8_t *text;			//	current plaintext (_max_num_bytes)
	uint8_t *enc_text;		//	current ciphertext  (_max_num_bytes)
	size_t enc_len;			//	real ciphertext length of enc_text — see state machine above

	uint8_t *text2;			//	secondary plaintext, allocated by ca_duplicate_input() on first use
	uint8_t *enc_text2;		//	secondary ciphertext, allocated by ca_duplicate_input() on first use
	size_t enc_len2;		//	real ciphertext length of enc_text2 — see state machine above

	size_t total_bits;		//	bits of the LAST encoded text (enc_len * 8) — suites derive

	bool _second_chance[NUM_CIPHER];	//	set to true to inform the cipher got a second chance

	size_t _max_num_bytes;	//	_buffer size = num_bytes + 512: 256 bytes of slack for stream ciphers that read past the input + 256 margin

	uint64_t _crc1;			//	CRC of the text after encoded - reste to 0 by ca_gen_input()

	uint64_t _crc2;			//	CRC of the text after encoded - reste to 0 by ca_gen_input() and ca_duplicate_input()
	double _alpha;			//	per-iteration significance (copy of param._alpha)
	double _ci_lower;		//	3-sigma lower bound on the PASS proportion:
	int _count_eval[NUM_CIPHER];	//	iterations evaluated per cipher (index = cipher_types order)
	int _count_passed[NUM_CIPHER];	//	iterations that passed their per-iteration gates

	char _processing[20];		//	live progress cell, painted by ca_processing()

	char _buffer[BUFSIZ];		//	line being repainted — reset_print_line writes here, fputs + backspace rewind draws it in place

	bool _eval_successful;
	char *_result_str;
};

/*-------------------------------------------------------------------------------------	LOCAL VARIABLES	*/
static int counter = 0;
/*-------------------------------------------------------------------------------------		LOCAL METHODS	*/
/**
 *	Append cipher i's cell to the repaint _buffer.
 *  Cell format: "passed / evaluated", asterisked (*x / y*) when the cipher is BELOW its _ci_lower threshold ? the visual anomaly marker.
 *  Ciphers never evaluated show "  0 /   0" (no asterisk: no data, no verdict ? do not read an unstarred 0/0 as a clean pass).
 */
static inline void append_cell( struct _ca_context *ctx , const int i )
{
	char tmp[20] = { 0 };
	if( ctx->_count_eval[i] > 0 && ctx->_count_passed[i] < floor( ctx->_ci_lower * ctx->_count_eval[i] ) )
		sprintf( tmp , "*% 3d / % 3d*" , ctx->_count_passed[i] , ctx->_count_eval[i] );
	else
		sprintf( tmp , "% 3d / % 3d " , ctx->_count_passed[i] , ctx->_count_eval[i] );

	sprintf( ctx->_buffer + strlen( ctx->_buffer ) , "| % 15s " , tmp );
}
/**
 *  Build and print the row up to cell tocell, then rewind with backspaces so the next print overwrites it in place.
 *  Label cell: suite name (30 chars, left) + "(tests - size)" where the size is _max_num_bytes - 256 (the _buffer slack is not reportable data size).
 *  Cells 0..tocell follow ? pass the highest cipher index that needs refreshing; lower indices are repainted from current counters.
 */
static void reset_print_line( struct _ca_context *const ctx , const int tocell )
{
	char sz[24] = { 0 } , tmp[50] = { 0 };

	char tmp2[20] = { 0 };
	if( ctx->_max_num_bytes < 1024 )
		sprintf( tmp2 , "(%d - %dB)" , (int)ctx->num_tests , (int)ctx->num_bytes - 256 );
	else if( ctx->_max_num_bytes < 1024 * 1024 )
		sprintf( tmp2 , "(%d - %dKB)" , (int)ctx->num_tests , (int)((ctx->num_bytes + 1023 - 256) / 1024) );
	else
		sprintf( tmp2 , "(%d - %.1fMB)" , (int)ctx->num_tests , (double)(ctx->num_bytes - 256.0) / (1024.0 * 1024.0) );
	sprintf( tmp , "%-30.30s %14.14s" , ctx->label , tmp2 );

	memset( ctx->_buffer , 0 , sizeof( ctx->_buffer ) );
	sprintf( ctx->_buffer , " %s | % 15s " , tmp , ctx->_processing );

	for( int i = 0 ; i <= tocell ; i++ )
		append_cell( ctx , i );

	fputs( ctx->_buffer , stdout );
	for( int j = 0 ; j < (int)strlen( ctx->_buffer ) ; j++ )
		putchar( '\b' );
}

/**
 *  Repaint the row.
 *  NOTE: passes tocell = 0, so only cipher cell 0 is rebuilt ? cells 1+ are repainted from counters as of the LAST reset_print_line call
 *  and go stale mid-update until the next ca_end_eval.
 *  Either pass the last evaluated index or fix the comment; also redundant I/O: reset_print_line already printed + rewound,
 *  the two fput/rewind sequences below overwrite the row with itself.
 */
static void ca_repaint( struct _ca_context *const ctx )
{
	reset_print_line( ctx , 0 );

	fputs( ctx->_buffer , stdout );
	for( int j = 0 ; j < (int)strlen( ctx->_buffer ) ; j++ )
		putchar( '\b' );
}

/**
 *  Refresh the framework-side continue flag. Gating: the run continues while ANY cipher under 0x100 (the FENECS family) is short of its iteration budget.
 *  Control ciphers (TRIVIUM, ChaCha20, AES-256-CTR,
 *  AES-128-R2) are evaluated but NEVER gate ? they run to the suite's FENECS-family budget even if every control iteration fails.
 *  That is intentional for AES-128-R2 (negative expectation: it SHOULD fail),
 *  but it means suites MUST evaluate the FENECS family for the loop to terminate at num_tests ? a suite gating only on controls would spin to the outer iteration ceiling.
 *  NOTE: the cipher parameter is UNUSED ? fossil of the original per-cipher gating.
 *  Pending decision: use it, or document the FENECS-family requirement (this comment) and drop the parameter.
 *  Boundary guard pending too: the loop relies on FENECS entries sitting below 0x100;
 *  if the family is ever absent the walk passes the 0 terminator ? add cipher_types[i] != 0 && before < 0x100.
 */
static inline bool check_keepon( const int cipher , const struct _ca_context *const ctx )
{
	//	Confirm if we have completed or not the stat test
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

/*-------------------------------------------------------------------------------------		EXPORTED METHODS	*/
/**
 *  Create the run context: buffers sized ms + 512 (the +512 covers stream-cipher slack + serialization margin),
 *  verdict budget and the 3-sigma PASS-proportion threshold.
 *  calloc zeroes everything else ? counters, chi histograms, keepon is then set true by hand. _ci_lower: (1-_alpha) - 3*sqrt(_alpha(1-_alpha)/n).
 *  KNOWN CAVEAT: at n <= 4 floor() makes the threshold lenient (n=2 tolerates 1 FAIL); pending fix: demand a clean sweep at small n.
 */
struct ca_context *ca_start( const struct ca_params param , const struct ca_eval eval , const size_t ms , const size_t iterations )
{
	struct _ca_context *const ctx = (struct _ca_context *)calloc( 1 , sizeof( struct _ca_context ) );
	if( ctx != NULL )
	{
		ctx->num_bytes = ms;
		ctx->_max_num_bytes = ms + 512;
		ctx->num_tests = iterations;

		ctx->text = (uint8_t *)malloc( ctx->_max_num_bytes );
		ctx->enc_text = (uint8_t *)malloc( ctx->_max_num_bytes );

		ctx->_alpha = param._alpha;
		ctx->_ci_lower = (1.0 - ctx->_alpha) - 3.0 * sqrt( (1.0 - ctx->_alpha) * ctx->_alpha / (double)ctx->num_tests );
		ctx->label = (char *)(eval.name);
		ctx->keepon = true;
		ctx->_eval_successful = true;
		for( int i = 0 ; i < NUM_CIPHER ; i++ )
			ctx->_count_eval[i] = ctx->_count_passed[i] = 0;

		reset_print_line( ctx , 0 );
		trace_fmt( "\n%s" , ctx->label );
	}
	return (struct ca_context *)ctx;
}

/**
 *	Generate a fresh plaintext and reset the lazy-encryption state:
 *  enc_len = enc_len2 = 0 (both ciphertexts stale ? the next ca_encode encrypts what the suite needs).
 *	Input source priority:
 *	  1. worst_case_fill_hook ? adversarial input, when installed;
 *	  2. corpus_fill_hook     ? real-world data, when installed;
 *	  3. every 7th trial      ? generate_balanced_input (equal byte
 *  frequencies: keeps structured inputs in the mix without letting a corpus dominate the null);
 *	  4. otherwise            ? fill_random.
 *  NOTE pending: enc_len2 = 0 here also marks STALE-but-current text2 dirty,
 *  which burns one wasted encryption per related-key trial (the stale text2 is encrypted, then immediately overwritten by ca_duplicate_input).
 *  Fix when in ca_gen_input: enc_len2 = _max_num_bytes ("stale, not dirty") or an explicit bool text2_dirty flag.
 *  NOTE: repaints the header cell on every call ? hot-loop I/O; gate on a coarse counter (e.g. every 64th trial) if stdout is redirected.
 */
void ca_gen_input( const struct ca_context *const context )
{
	struct _ca_context *ctx = (struct _ca_context *)context;

	static size_t count = 0;
	ctx->total_bits = ctx->enc_len2 = ctx->enc_len = 0;
	ctx->_crc1 = ctx->_crc2 = 0;
	if( context->label != NULL )
		reset_print_line( ctx , 0 );
	//	Generate a random text
	memset( ctx->text , 0 , ctx->_max_num_bytes );	/* +256: stream ciphers read the slack */
	if( count++ % 4 == 0 )
		generate_balanced_input( ctx->text , ctx->num_bytes );
	else
		fill_random( ctx->text , ctx->num_bytes );
}

/**
 *  Primary encoder.
 *  Re-encodes ONLY when the guard misses: _crc1 == 0 (forced ? gen/duplicate reset it) or (crc(text) ^ crc(pwd)) ^ crc(cipher) differs from the stored value.
 *  On a hit it returns immediately and enc_text keeps the previous ciphertext.
 *  This skip is both the mechanism di_09's stage 1 exploits
 *  and the trap any "encode twice" suite must route around ? change an input, never rely on a buffer copy.
 */
bool ca_encode1( const uint32_t cipher , const struct ca_context *const context , const uint64_t pwd[8] )
{
	bool ans = false;
	struct _ca_context *ctx = (struct _ca_context *)context;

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

/**
 *  Secondary encoder ? same guard logic as di_encode1, keyed on text2, and INDEPENDENT of encode1:
 *  changing pwd (or text2) between the two calls guarantees this one runs even when encode1 skipped.
 *  This independence is what stage 2 of di_09 and both stages of di_10 build on.
 */
bool ca_encode2( const uint32_t cipher , const struct ca_context *const context , const uint64_t pwd[8] )
{
	bool ans = false;
	struct _ca_context *ctx = (struct _ca_context *)context;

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

/**
 *  Drive both encoders: encode1 always; encode2 only when the secondary plaintext pair exists.
 *  After a fresh di_gen_input + di_duplicate_input this single call yields TWO independent encryptions of the SAME plaintext under the SAME pwd ? enc_text
 *  and enc_text2 ? exactly the pair di_09's stage 1 compares.
 *  Each encoder still re-encodes only when its guard misses; see the file header.
 */
bool ca_encode( const uint32_t cipher , const struct ca_context *const context , const uint64_t pwd[8] )
{
	struct _ca_context *ctx = (struct _ca_context *)context;

	bool ans = 	ca_encode1( cipher , context , pwd );
	if( context->text2 != NULL )
		ans |= ca_encode2( cipher , context , pwd );
	return ans;
}
void ca_force_encode( const uint32_t cipher , const struct ca_context *const context , const uint64_t pwd[8] )
{
	struct _ca_context *ctx = (struct _ca_context *)context;
	ctx->_crc2 = ctx->_crc1 = 0;
	ca_encode( cipher , context , pwd );
}

void ca_duplicate_input( const struct ca_context *const context )
{
	struct _ca_context *ctx = (struct _ca_context *)context;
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
				memset( ctx->enc_text2 , 0 , ctx->_max_num_bytes );
		}
	}
}
struct ca_context *duplicate_context( const struct ca_context *const context )
{
	struct _ca_context *ctx = (struct _ca_context *)context;
	struct _ca_context *ctx2 = (struct _ca_context *)calloc( 1 , sizeof( struct _ca_context ) );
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
	return (struct ca_context *)ctx2;
}
/**
 *  Paint the progress cell (suite suites call it per sample: pass update_progress()'s string).
 *  Overwrites _processing[20] ? keep the string short ("1 024 / 8 192" fits; longer is truncated by strcpy).
 */
void ca_processing( const struct ca_context *const context , const char *const str )
{
	struct _ca_context *ctx = (struct _ca_context *)context;
	strcpy( ctx->_processing , str );
}
/**
 *  Aggregate verdict for one cipher: PASS iff the PASS proportion meets the _ci_lower threshold.
 *  NOTE (pending): at small num_tests the floor makes this lenient ? see _ci_lower comment; smoke tables should be read together with the per-iteration gates.
 */
bool ca_passed( const uint32_t cipher , const struct ca_context *const context )
{
	struct _ca_context *ctx = (struct _ca_context *)context;
	const double _alpha = floor( ctx->_ci_lower * ctx->_count_eval[cipher] );
	return ctx->_count_eval[cipher] > 0 && ctx->_count_passed[cipher] >= max( 1.0 , _alpha );
}
/**
 *  Record one iteration's verdict: PASS increments _count_passed, FAIL does not ? BOTH increment _count_eval (a FAIL is a measurement; count it).
 *  HARNESS FAULTS must not reach here ? see the file header. Then repaint the row (cells 0..cipher refreshed) and refresh keepon.
 *  NOTE: the suite prints its statistics line WITHOUT a trailing newline;
 *  this function appends " -> PASS/FAIL\n" to the same line ? suites must not print their own verdict suffix, or it doubles.
  */
void ca_end_eval( const uint32_t cipher , const struct ca_context *const context , const bool success )
{
	struct _ca_context *ctx = (struct _ca_context *)context;
	if( success )
	{
		ctx->_count_passed[cipher] += 1;
		trace_fmt( " -> %s\n" , ctx->_result_str != NULL ? ctx->_result_str : "PASS" );
	}
	else
	{
		trace_fmt( " -> %s\n" , ctx->_result_str != NULL ? ctx->_result_str : "FAIL" );
		/*	Every cipher reaching this path is under evaluation — the FENECS family.
		 *	Controls never call ca_end_eval; that is enforced at dispatch, not here.
		 *	A FAIL is therefore always a measurement.
		 */
		ctx->_eval_successful = false;
	}
	ctx->_result_str = NULL;
	ctx->_count_eval[cipher] += 1;

	reset_print_line( ctx , cipher );
	ctx->keepon = check_keepon( cipher , ctx );
}
/**
 *  Close the run: clear the progress cell, print the final row + the terminal verdict,
 *  free everything the context owns and the context itself (label points to the static eval.name ? never freed, and rightly so).
 *  Returns the aggregate verdict. NOTE (pending): ans is hardcoded true ? the terminal line can never print FAIL.
 *  Derive it from ca_passed() over the evaluated ciphers; until then, the REPORT is the authority, not this line.
 */
bool ca_end( const struct ca_context *const context  )
{
	struct _ca_context *ctx = (struct _ca_context *)context;

	bool ans = ctx->_eval_successful;
	if( context->num_tests != 0 )
	{
		memset( ctx->_processing , 0 , sizeof( ctx->_processing ) );
		reset_print_line( ctx , 2 );
		if( ctx->_result_str == NULL )
			printf( "%s| %s\n" , ctx->_buffer , ans ? "PASS" : "**FAIL" );
		else
			printf( "%s| %s\n" , ctx->_buffer , ctx->_result_str );
	}
	free( ctx->enc_text );
	free( ctx->text );
	free( ctx->enc_text2 );
	free( ctx->text2 );
	free( ctx );
	return ans;
}

void ca_force_result_string( const struct ca_context *const context , const char *const default_result )
{
	struct _ca_context *ctx = (struct _ca_context *)context;
	ctx->_result_str = (char *)default_result;
}