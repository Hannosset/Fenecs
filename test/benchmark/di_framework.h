/**
 *  PROJECT Shangri-La Network
 *    @file di_framework.h
 *   @brief design & implementation evaluation framework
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
#ifndef __DI_FRAMEWORK_H_INCLUDED__
#define __DI_FRAMEWORK_H_INCLUDED__

/*	----------------------------------------------------------------------------------------------------
	DESIGN-IMPLEMENTATION TEST FRAMEWORK — header

	One framework, two buffer pairs, one cache guard per pair. The primary pair (text -> enc_text) is driven by di_encode1 under the _crc1 guard; 
	the secondary pair (text2 -> enc_text2) by di_encode2 under the _crc2 guard.
	The secondary pair exists only after di_duplicate_input(); until then text2/enc_text2 are NULL. di_encode() drives BOTH encoders — suites that need only one ciphertext simply never allocate the second pair.

	THE CACHE GUARD (the part suites must understand before touching buffers): 
	each encoder stores crc(plaintext) ^ crc(pwd) ^ crc(cipher) after a successful run and re-encodes ONLY when that stored value is 0 (forced — 
	set by di_gen_input / di_duplicate_input) or when the recomputed value differs. Consequences:
	same text + same pwd + same cipher means SKIP and the buffers stay untouched; ANY change to text, pwd or cipher means RUN; 
	and a memcpy into enc_text/enc_text2 does NOT invalidate the guard — buffer content and guard state are independent, so never rely on a buffer copy to trigger a re-encode (see the di_09 history).
 */

 //	-------------------------------------------------------------------------------------	MACRO DEFINITION
#define	DI_REPORT_FILE	"report/design_implementation_report.md"
#define MAX_SIZE_ARR	7		//	size points per suite: 512 B .. 1 MB (see di_main.c)

#ifdef __cplusplus
extern "C" {
#endif
	//-------------------------------------------------------------------------------------	TYPES
	//	Suite parameter set: the size ladder every suite sweeps, shared by all suites so the report rows stay comparable across the whole battery.
	struct di_params
	{
		size_t msg_size[MAX_SIZE_ARR];	//	requested plaintext sizes; hooks may produce less (see di_gen_input)

		double alpha;	//	significance level behind the CI floor — di_main.c sets 0.01 for this battery
	};
	typedef enum ca_eval_enum di_eval_mode;		//	run-depth selector: indexes di_eval.eval_iter[]

	//	One registered suite: entry point, per-mode iteration budget, one-line intent for the register reader.
	struct di_eval
	{
		const char *const name;
		bool (*eval)(struct di_context *const ctx , const struct di_params param);
		/*	iterations per run depth (smoke / mid / full); the budgets are deliberate, not cosmetic —
			deterministic suites run 1 because a second iteration can only re-confirm, statistical suites buy independent pwd/plaintext draws; the rationale lives in the di_main.c register 
		*/
		size_t eval_iter[3];
		const char *const comments;		//	one-line intent, meant for the register reader, not the report
	};

	//	Public view of the suite context; defined as struct _di_context in di_framework.c. Suites see const where the framework mutates — the const here is view-only, not a promise about the underlying object.
	struct di_context
	{
		const char *const label;	//	points to eval.name (static string) — NOT owned, never freed
		/*	framework-side continue flag: di_end_eval refreshes it (check_keepon keeps the run alive while any FENECS-family cipher is short of its budget); suites may force false to stop early */
		const bool keepon;
		const size_t num_tests;		//	per-cipher iteration budget (the _ci_lower denominator); 0 if duplicated
		const size_t num_bytes;		//	actual input size of THIS plaintext — set by di_gen_input (hooks may return less)

		const size_t hdr_len;		//	length of the serialized FENECS header (CRC64 region) — set by di_serialize

		uint8_t *const text;		//	current plaintext, _max_num_bytes bytes
		uint8_t *const enc_text;	//	current ciphertext, _max_num_bytes bytes
		const size_t enc_len;		//	real ciphertext length of enc_text — see the guard state machine above

		uint8_t *const text2;		//	secondary plaintext — NULL until di_duplicate_input(), then a copy of text
		uint8_t *const enc_text2;	//	secondary ciphertext — NULL until di_duplicate_input()
		const size_t enc_len2;		//	real ciphertext length of enc_text2; 0 marks "stale / not yet encoded"

		const size_t total_bits;	//	bits of the LAST encode1 output (enc_len * 8) — suites derive from it

		/*	optional input override: when non-NULL, di_gen_input hands the buffer to this hook instead of the default generator; the hook returns true when it filled the buffer (pattern suites) */
		bool (*specific_gen_input)(uint8_t *const test , const size_t num_bytes);
	};
	//-------------------------------------------------------------------------------------	INLINES
	/*	Human-readable "(<tests> - <size>)" cell for the progress line. NOTE (pending decision): 
		the KB/MB branches here subtract a fixed 256 B of presumed overhead while reset_print_line() in di_framework.c
		subtracts ROUNDUP_BYTES (512) — the two size displays therefore disagree by 256 B; pick one convention and make both match. 
	*/
	static inline char *di_qty_size( const struct di_context *const context , char *const tmp2 )
	{
		if( context->num_bytes < 1024 )
			sprintf( tmp2 , "(%d - %dB)" , (int)context->num_tests , (int)context->num_bytes - 256 );
		else if( context->num_bytes < 1024 * 1024 )
			sprintf( tmp2 , "(%d - %dKB)" , (int)context->num_tests , (int)((context->num_bytes + 1023 - 256) / 1024) );
		else
			sprintf( tmp2 , "(%d - %.1fMB)" , (int)context->num_tests , (double)(context->num_bytes - 256.0) / (1024.0 * 1024.0) );
		return tmp2;
	}

	/*	Offset (1-based) of the first duplicate n-byte block in data, aligned from offset 0; returns 0 when all aligned blocks are distinct — 
		the PASS convention of every repetition suite. 
		CAVEATS (documented, not fixed): the LAST full block is never tried as a source, because its only possible duplicate would lie behind it, by design of the scan order; 
			data_len < n makes the expression `data_len - n` wrap, so never call with len < n; a trailing partial block is ignored, the scan is strictly block-aligned. 
	*/
	static size_t block_unicity( const uint8_t *const data , const size_t data_len , const size_t n )
	{
		for( const uint8_t *ptr = data ; ptr < (data + data_len - n) ; ptr += n )
		{
			for( const uint8_t *ptr2 = ptr + n ; ptr2 < data + data_len ; ptr2 += n )
				if( memcmp( ptr , ptr2 , n ) == 0 )
					return (size_t)(ptr2 - data);
		}
		return 0;
	}
	//-------------------------------------------------------------------------------------	API
	/*	Allocate and initialize one suite run: buffers sized (ms + ROUNDUP_BYTES), zeroed guards and statistics, 
		the CI threshold from param.alpha, the live progress row and the trace header. 
		calloc is deliberate — every field starts at its "unset" value: enc_len 0, guards 0 (so the first encode always runs) and text2/enc_text2 NULL until di_duplicate_input() creates them. 
	*/
	struct di_context *di_start( const struct di_params param , const struct di_eval eval , const size_t ms , const size_t iterations );

	/*	Produce a fresh plaintext of msg_size bytes into ctx->text — 
		random by default, or through the specific_gen_input hook when a suite installs one (pattern suites: all-repeat, periods, zeros).
		Side effects every suite relies on: both guards go to 0 so the next di_encode runs BOTH encoders, 
		enc_len and enc_len2 go to 0 so both ciphertexts are marked stale, and every third call swaps fill_random for generate_balanced_input (equal 0/1 density) 
		so a biased generator upstream cannot drift the byte statistics the suites measure against. 
	*/
	void di_gen_input( const struct di_context *const context , const size_t msg_size );

	/*	Paint the live progress cell; suites call it once per sample with a short display string (the format_size output). Overwrites _processing[20], so longer strings are truncated — keep it short. */
	void di_processing( const struct di_context *const context , const char *const str );

	/*	Duplicate text into text2 and serialize-encrypt it into enc_text2 as a full FENECS object (header + ciphertext): enc_len2 is the FULL serialized length, hdr_len the header region only. 
		The tampering suites probe this object bit by bit; the size-tolerance suite reads hdr_len as the region the parser must consume exactly. 
		Returns false when the secondary pair is missing or the serializer reported no header. 
	*/
	bool di_serialize( const uint32_t cipher , const struct di_context *const context , const uint64_t pwd[8] );

	/*	Deserialize-decrypt enc_text2 back into text2. Requires the secondary pair and enc_text2 holding a serialized object at least as long as the last ciphertext (enc_len2 >= enc_len); 
		this is the decrypt leg of the size-tolerance suite's file-free round trip. 
		Returns false otherwise. 
	*/
	bool di_deserialize( const struct di_context *const context , const uint64_t pwd[8] );

	/*	Drive both encoders: encode1 always; encode2 only when the secondary pair exists. 
		After a fresh di_gen_input + di_duplicate_input this single call yields TWO independent encryptions of the SAME plaintext under the SAME pwd — 
		enc_text and enc_text2 — which is exactly what di_09's stage 1 compares. 
		Each encoder still re-encodes only when its guard misses; see the file header. 
	*/
	bool di_encode( const uint32_t cipher , const struct di_context *const context , const uint64_t pwd[8] );

	/*	Primary encoder alone, guard _crc1. Re-encodes only when the guard misses: 
		_crc1 == 0 (forced by gen/duplicate) or (crc(text) ^ crc(pwd)) ^ crc(cipher) differs from the stored value. 
		On a hit it returns immediately and enc_text keeps the previous ciphertext — 
		this skip is both the mechanism di_09 exploits and the trap any "encode twice" suite must route around (change an input, never memcpy). 
	*/
	bool di_encode1( const uint32_t cipher , const struct di_context *const context , const uint64_t pwd[8] );

	/*	Secondary encoder alone, guard _crc2, keyed on text2 — same guard logic as encode1 but INDEPENDENT of it: 
		changing pwd (or text2) between the two calls guarantees this one runs even when encode1 skipped. 
		This independence is what stage 2 of di_09 and di_10 build on. 
	*/
	bool di_encode2( const uint32_t cipher , const struct di_context *const context , const uint64_t pwd[8] );

	/*	Copy text -> text2 and (re)allocate/zero enc_text2; enc_len2 goes to 0, marking the old enc_text2 stale. 
		NOTE: this call resets NEITHER guard by itself — _crc1 stays (text is untouched) and _crc2 stays until the next encode2 sees a changed text2 CRC or a fresh di_gen_input zeroes both. 
	*/
	bool di_duplicate_input( const struct di_context *const context );

	/*	Fresh context with its OWN text/enc_text pair — 
		an independent encode space for suites that must hold a second ciphertext alive while the primary context keeps encoding (the parallel-buffer pattern). 
		No secondary pair is allocated: di_duplicate_input on the clone starts from NULL. 
		The caller frees the clone via di_end; num_tests == 0 suppresses its progress row. 
	*/
	struct di_context *di_duplicate_context( const struct di_context *const context );

	/*	Aggregate verdict for one cipher: PASS iff the observed PASS count meets the _ci_lower floor.
		KNOWN CAVEAT: at small num_tests the floor degenerates (n = 1 gives 0 — unconditional PASS), so smoke-depth verdicts rest on the per-iteration gates the suites carry in their own rc.
	*/
	bool di_passed( const uint32_t cipher , const struct di_context *const context );

	/*	Record ONE iteration: a FAIL counts as a measurement (both counters increment, only PASS raises _count_passed), 
		repaints the progress row with cells 0..cipher refreshed, refreshes keepon, and appends " -> PASS/FAIL" to the suite's statistics line — 
		suites must NOT print their own verdict suffix or it doubles. HARNESS FAULTS must never reach here; see di_framework.c's file header. 
	*/
	void di_end_eval( const uint32_t cipher , const struct di_context *const context , const bool success );

	/*	Suite teardown: final progress row (only when a budget was actually run — duplicated contexts and 
		zero-budget calls skip the repaint), free everything including both secondary buffers (free(NULL) is a no-op), and return the suite-level verdict accumulated by di_end_eval. 
	*/
	bool di_end( const struct di_context *const context );

	/*	Install a custom PASS/FAIL suffix for di_end_eval's trace output (e.g. a named verdict instead of the default token); NULL restores the default. */
	void di_force_result_string( const struct di_context *const context , const char *const default_result );

#ifdef __cplusplus
}
#endif

#endif	//	__DI_FRAMEWORK_H_INCLUDED__
