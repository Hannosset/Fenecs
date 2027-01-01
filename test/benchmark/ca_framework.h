/**
 *  PROJECT Shangri-La Network
 *    @file ca_framework.h
 *   @brief Cryptanalysis framework interface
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
#ifndef __CA_FRAMEWORK_H_INCLUDED__
#define __CA_FRAMEWORK_H_INCLUDED__

//	-------------------------------------------------------------------------------------	MACRO DEFINITION
/**
 *  Path of the markdown report the battery appends to.
 *  Relative to the working directory the binary is launched from — run the battery from the project root or the report lands wherever the shell puts it.
 */
#define	CRYPTANALYSIS_REPORT_FILE	"report/cryptanalysis_report.md"

#ifdef __cplusplus
extern "C" {
#endif

	//-------------------------------------------------------------------------------------	TYPES	
/**
 *  Parameters block shared by every cryptanalysis suite.
 *  Not every suite uses every field — each suite's header trace states the subset it consumes and its null model. Fields are laid out by attack class:
 *
 *	msg_size .............. nominal plaintext size for the run (the framework adds slack: see _max_num_bytes).
 *
 *	Sweep .................. bit-position sweeps shared by the differential / truncated / boomerang family:
 *	  sweep_bits ........... number of input bit positions to sweep (8 or 4 — coarse vs fine word resolution),
 *	  positions ............ positions to test per bit [1; msg_size],
 *	  trials ............... trials per position,
 *	  samples .............. number of output BYTES scored per trial
 *  (evenly spread over the ciphertext; 512 today — must not exceed MAX_*_SAMPLES in the consuming suite).
 *
 *	hodiff_trials[0..3] .... trial budget per higher-order differential order (0 = order disabled).
 *
 *	slide_samples/bits ..... slide-attack pairing: pairs collected and bits compared per pair.
 *
 *  mitm_trials / mitm_keys  meet-in-the-middle budgets: double-encryption trials and wrong-key candidates per trial (tiered by msg_size; 0 = tier default).
 *
 *	diff_bits / diff_s ..... the differential-family idiom:
 *  diff_bits input positions x diff_s trials each — the per-iteration trial grid.
 *
 *	lin_s .................. known plaintext/ciphertext pairs for the linear suite (65K mask pairs over them).
 *
 *	key_bits / key_s ....... related-key sweep: key_bits evenly spread
 *  key positions x key_s trials each; the key is 512 bits (pwd[8]).
 *
 *  timing / tvla / hamming  side-channel budgets: timing dispersion samples, TVLA trace count, Hamming-weight correlation samples. (Suites pending.)
 *
 *	cubes / keys ........... cube-attack limits: cubes probed, keys per cube. (Suite pending.)
 *
 *	_alpha .................. per-iteration significance level (0.001).
 *  Feeds _ci_lower below; the per-suite gates (5.0 z, wide-threshold) are calibrated against CA_ALPHA, which must stay equal to this — they are two faces of one budget.
 */
	struct ca_params
	{
		// Message size parameters
		size_t msg_size;                // Message size for the test

		// Sweep parameters
		size_t sweep_bits;           // Number of bits to sweep (8 or 4)
		size_t positions;            // Number of positions to test [1; msg_size]
		size_t trials;               // Number of trials
		size_t samples;              // Number of samples [1; msg_size]

		// Higher-order differential parameters
		size_t hodiff_trials[4];      // Trials for each order (0-3)

		// Slide attack parameters
		size_t slide_samples;        // Number of slide samples
		size_t slide_bits;           // Number of slide bits

		// Cross-comparison parameters
		// Differential comparison
		size_t diff_bits;            // Number of differential bits
		size_t diff_s;               // Differential samples

		// Linear comparison
		size_t lin_s;                // Linear samples

		// Related-key comparison
		size_t key_bits;             // Number of key bits
		size_t key_s;                // Related-key samples

		// Side-channel parameters
		size_t timing;              // Timing dispersion samples
		size_t tvla;                // TVLA samples
		size_t hamming;             // Hamming correlation samples

		// Cube test parameters
		size_t cubes;               // Maximum number of cubes (8)
		size_t keys;                // Maximum number of keys (5)

		double _alpha;              // Significance level (default 0.001)

		// Meet-in-the-middle parameters (appended last: positional-init safety)
		size_t mitm_trials;         // Double-encryption trials (0 = tier by msg_size)
		size_t mitm_keys;           // Wrong-key candidates per trial (0 = tier)
	};

	typedef enum
	{
		development = 0 , basic = 1 , publish = 2
	}ca_eval_mode;
	/**
	 *  Suite registration record — one per cryptanalysis suite, held in the battery's table and dispatched by main().
	 *	  name ........... column/trace label ("Truncated diff", "Linear"...).
	 *	  eval ........... the suite body; returns true when the iteration was RUN (verdict comes via ca_end_eval), so the framework can distinguish "ran and failed" from "never ran".
	 *	  category ....... grouping for the report ("classical", ...).
	 *	  comments ....... one-line scope note for the report index.
	 */
	struct ca_eval
	{
		const char *const name;
		size_t msg_size[3];		//	msg_size for each of the ca_eval_mode
		size_t eval_iter[3];	//	number of iteration for each ca_eval_mode
		bool (*eval)(struct ca_context *const ctx , const struct ca_params param);
		const char *const category;
		const char *const comments;
	};

	/**
	 *  Per-run working state. One context per suite invocation; ca_start calloc()s it fresh, so NOTHING persists between suite runs — counters, verdicts and histograms die with the run.
	 *
	 *  LAZY-ENCRYPTION STATE MACHINE (the part suites depend on): enc_len / enc_len2 are DIRTY FLAGS as much as lengths:
	 *	    0 ......... _buffer contents stale, ca_encode must (re)encrypt;
	 *  non-zero .. _buffer holds a current ciphertext for the present plaintext, ca_encode leaves it alone.
	 *	  ca_gen_input  : new text; enc_len = enc_len2 = 0 (both stale).
	 *  ca_duplicate_input: text2 = copy of text; enc_len2 = 0 (text2 stale, text still current — enc_len untouched).
	 *	  ca_encode     : encrypts ONLY what is stale; the "gen -> duplicate -> XOR _alpha -> encode" idiom costs exactly 2 live encryptions.
	 */
	struct ca_context
	{
		const char *const label;				//	points to eval.name (static string) — NOT owned, never freed
		const bool keepon;	         //	framework-side continue flag: ca_end_eval refreshes it
		const size_t num_tests;		//	per-cipher iteration budget (the _ci_lower denominator) - 0 if duplicated
		const size_t num_bytes;		//	actual input size of THIS plaintext — set by ca_gen_input (hooks may return less than msg_size)

		uint8_t *const text;			//	current plaintext (_max_num_bytes)
		uint8_t *const enc_text;		//	current ciphertext  (_max_num_bytes)
		const size_t enc_len;			//	real ciphertext length of enc_text — see state machine above

		uint8_t *const text2;			//	secondary plaintext, allocated by ca_duplicate_input() on first use
		uint8_t *const enc_text2;		//	secondary ciphertext, allocated by ca_duplicate_input() on first use
		const size_t enc_len2;		//	real ciphertext length of enc_text2 — see state machine above

		const size_t total_bits;		//	bits of the LAST encoded text (enc_len * 8) — suites derive
	};

	//-------------------------------------------------------------------------------------	INLINES	
	/**
	 *  Progress denominators: formatted once per suite run, reused per sample. Static storage — not thread-safe (fine: the battery is single-threaded).
	 */
	static inline char *init_progress( const size_t max_iteration )
	{
		static char tmp2[20] = { 0 };
		format_thsep( max_iteration , tmp2 , sizeof( tmp2 ) );
		return tmp2;
	}
	/**
	 *  Progress "done/total" strings; the two static buffers alternate, so the returned pointer stays valid until the next call. Not thread-safe.
	 */
	static inline char *update_progress( const size_t iteration , const char *str )
	{
		static char tmp[2][20] = { 0 };
		format_thsep( iteration , tmp[1] , sizeof( tmp[1] ) );
		sprintf( tmp[0] , "%s / %s" , tmp[1] , str );
		return tmp[0];
	}
	static inline char *ca_qty_size( const struct ca_context *const context , char *const tmp2 )
	{
		if( context->num_bytes < 1024 )
			sprintf( tmp2 , "(%d - %dB)" , (int)context->num_tests , (int)context->num_bytes - 256 );
		else if( context->num_bytes < 1024 * 1024 )
			sprintf( tmp2 , "(%d - %dKB)" , (int)context->num_tests , (int)((context->num_bytes + 1023 - 256) / 1024) );
		else
			sprintf( tmp2 , "(%d - %.1fMB)" , (int)context->num_tests , (double)(context->num_bytes - 256.0) / (1024.0 * 1024.0) );
		return tmp2;
	}
	//	-------------------------------------------------------------------------------------	API	
	/**
	 *  Create a fresh context and paint the header row. Every suite run starts here; counters, verdicts and histograms start from zero.
	 *	  ms .......... nominal plaintext size (_max_num_bytes = ms + 512),
	 *  iterations .. per-cipher iteration budget (num_tests). Returns NULL on allocation failure — suites must check.
	 */
	struct ca_context *ca_start( const struct ca_params param , const struct ca_eval eval , const size_t ms , const size_t iterations );

	/**
	 *  Generate a fresh plaintext and reset the lazy-encryption state (enc_len = enc_len2 = 0 — both buffers stale).
	 *  Input source priority: worst_case_fill_hook > corpus_fill_hook > every-7th balanced input > random fill.
	 *  The balanced/7 pattern keeps structured inputs in the mix without letting the corpus dominate.
	 *  Paints the header cell on every call (hot-loop I/O — see note in ca_framework.c about gating it).
	 */
	void ca_gen_input( const struct ca_context *const context );

	/**	Update the progress cell (thin wrapper over ca_processing above). */
	void ca_processing( const struct ca_context *const context , const char *const str );

	/**
	 *  Encrypt the STALE buffers only, under the given password: text  -> enc_text  when enc_len == 0  (and cipher within budget);
	 *	  text2 -> enc_text2 when enc_len2 == 0 and enc_text2 != NULL. Encodes with cipher_types[cipher]; sets total_bits from enc_len.
	 *  Budget guard: once _count_eval[cipher] reaches num_tests, enc_len and total_bits are zeroed — suites must treat a zeroed total_bits as "out of budget", NOT as a zero-length ciphertext.
	 *  NOTE: the text2 branch has no budget guard — a suite re-encoding text2 past budget still encrypts. Pending review.
	 */
	bool ca_encode1( const uint32_t cipher , const struct ca_context *const context , const uint64_t pwd[8] );
	bool ca_encode2( const uint32_t cipher , const struct ca_context *const context , const uint64_t pwd[8] );
	bool ca_encode( const uint32_t cipher , const struct ca_context *const context , const uint64_t pwd[8] );
	void ca_force_encode( const uint32_t cipher , const struct ca_context *const context , const uint64_t pwd[8] );

	/**
	 *  PENDING: container serialization path (serialize on encrypt, decrypt on load).
	 *  Dead code in ca_framework.c carries two known bugs — see its comment block before reviving.
	 *  void ca_serialize( const uint32_t cipher , const struct ca_context *const context , const uint64_t pwd[8] );
	 *  void ca_deserialzie( const struct ca_context *const context , const uint64_t pwd[8] );
	 */

	/**
	 *  Snapshot the current plaintext into text2 and mark it stale. Allocates text2/enc_text2 on FIRST use (lazy); afterwards only copies and zeroes.
	 *  The caller then XORs its difference into text2 and calls ca_encode to materialize the second ciphertext.
	 *  NOTE: enc_text2 is zeroed here but NOT encrypted — enc_len2 = 0 is the dirty flag ca_encode acts on.
	 */
	void ca_duplicate_input( const struct ca_context *const context );
	struct ca_context *duplicate_context( const struct ca_context *const context );
	/**
	 *  Paint the progress cell (suite suites call it per sample: pass update_progress()'s string).
	 *  Overwrites _processing[20] — keep the string short ("1 024 / 8 192" fits; longer is truncated by strcpy).
	 */
	void ca_processing( const struct ca_context *const context , const char *const str );
	/**
	 *  Aggregate verdict for one cipher: PASS iff the PASS proportion meets the _ci_lower threshold.
	 *  NOTE (pending): at small num_tests the floor makes this lenient — see _ci_lower comment;
	 *  smoke tables should be read together with the per-iteration gates.
	 */
	bool ca_passed( const uint32_t cipher , const struct ca_context *const context );
	/**
	 *  Record one iteration's verdict and repaint the row: success=true  -> _count_passed++,
	 *  trace " -> PASS" success=false -> trace " -> FAIL" (_count_eval still increments — a FAIL is a measurement; a HARNESS FAULT is not,
	 *  and must not reach this call — see the note in ca_framework.c) Also refreshes ctx->keepon via check_keepon:
	 *  the run continues while ANY FENECS-family cipher is short of its budget.
	 */
	void ca_end_eval( const uint32_t cipher , const struct ca_context *const context , const bool success );

	/**
	 *	Final line, free all context-owned buffers, free the context.
	 *  NOTE (pending): the terminal verdict is hardcoded PASS — derive it from ca_passed() over the evaluated ciphers before trusting the last line;
	 *  the report remains the authority.
	 */
	bool ca_end( const struct ca_context *const context );
	void ca_force_result_string( const struct ca_context *const context , const char *const default_result );

#ifdef __cplusplus
}
#endif

#endif	//	__CA_FRAMEWORK_H_INCLUDED__
