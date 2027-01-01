/**
 *  PROJECT Shangri-La Network
 *    @file di_main.c
 *   @brief DESIGN-IMPLEMENTATION SUITE REGISTER + RUNNERS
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
	DESIGN-IMPLEMENTATION SUITE REGISTER + RUNNERS

	di_main  — the full run: truncates the report (reset_file) and runs every registered suite in order, the report file is rewritten and ends with exactly one table per suite.
	di_items — a targeted run over a '-'-separated index list ("3-5-9"); it does NOT touch the report file, so each suite appends its table — 
				which is how duplicate tables appear when the same suite runs twice (the period-3 double-table lesson). The trace IS reset either way.

	The run-depth mode selects eval_iter for every suite: smoke / mid / full budgets, one per register entry. 
	Insertions in the middle of the register renumber the CLI list — di_items addresses suites by POSITION, so append new suites at the end or update the indices you use.
 */

#include "benchmark.h"

 /*-------------------------------------------------------------------------------------	EXTERNAL DECLARATION	*/
 /*	One prototype per registered suite; the order here must match di_fct_eval below, because di_items address suites by position (atoi(str) - 1) and a mid-table insertion silently renumbers the CLI list. */
bool di_eval_header_tampering( struct di_context *const ctx , const struct di_params param );
bool di_eval_message_tampering( struct di_context *const ctx , const struct di_params param );
bool di_eval_size_tolerance( struct di_context *const ctx , const struct di_params param );
bool di_eval_repet_all_repeat( struct di_context *const ctx , const struct di_params param );
bool di_eval_repet_period_2( struct di_context *const ctx , const struct di_params param );
bool di_eval_repet_period_3( struct di_context *const ctx , const struct di_params param );
bool di_eval_repet_period_5( struct di_context *const ctx , const struct di_params param );
bool di_eval_repet_low_entropy( struct di_context *const ctx , const struct di_params param );
bool di_eval_key_dependence( struct di_context *const ctx , const struct di_params param );
bool di_eval_avalanche( struct di_context *const ctx , const struct di_params param );

/*-------------------------------------------------------------------------------------	LOCAL VARIABLES	*/
/*	Shared size ladder: 512 B .. 1 MB in 7 points; every suite sweeps the same sizes so the report rows stay comparable across the whole battery. 
	NOTE: the header comment on struct di_params used to say "alpha default 0.001" while the register sets 0.01 — the register value is the operative one, 
		and the header now documents that. 
*/
static const struct di_params di_param_test =
{
	.msg_size =
	{
		  512
		, 1024 , 4 * 1024 , 16 * 1024 , 64 * 1024 , 256 * 1024
		, 1024 * 1024
	}
	, .alpha = 0.01
};

/*	Suite register; eval_iter = { smoke , mid , full } budgets. Deterministic properties (tampering, size tolerance) run at 1 — a single flip either breaks the parse/MAC 100% of the time or never, 
	so more iterations buy nothing. Statistical properties (repetition, avalanche, key dependence) buy independent pwd/plaintext draws: the repetition family 1/5/10, the pairwise suites 1/10/10.
	NOTE (pending): at smoke depth the _ci_lower floor degenerates to 0, so for the 1-iteration suites the run-level verdict must ride on each suite's own rc — di_passed would show PASS unconditionally. 
*/
static const struct di_eval di_fct_eval[] =
{
	  {
		.name = "Header tampering"
		, .eval = di_eval_header_tampering
		, .comments = "does every single-bit flip in the serialized header break the parse?"
	/*	the header content has nothing to do with the size of the message — only some values change, the header layout stays the same, so one sweep decides it at any size */
	, .eval_iter = { 1 , 1 , 1 }
  }
, {
	.name = "Message tampering"
	, .eval = di_eval_message_tampering
	, .comments = "does every single-bit flip in the encrypted message break the MAC?"
	/*	ciphertext bits are not correlated to a flipped plaintext bit, therefore one test is enough */
	, .eval_iter = { 1 , 1 , 1 }
  }
, {
	.name = "Size tolerance"
	, .eval = di_eval_size_tolerance
	, .comments = "does the parser consume exactly the declared length — garbage tail rejected, appended bytes ignored?"
	/*	similarly to the tampering suites: the parser either consumes the declared length exactly or it does not — deterministic, one iteration suffices */
	, .eval_iter = { 1 , 1 , 1 }
  }
, {
	.name = "All repeat"
	, .eval = di_eval_repet_all_repeat
	, .comments = "do 64 identical plaintext blocks yield 64 different ciphertext blocks?"
	/*	statistical: one fixed block replicated needs several pwd draws so a single coincidental block collision cannot mask a real one */
	, .eval_iter = { 1 , 5 , 10 }
  }
, {
	.name = "All repeat period 2"
	, .eval = di_eval_repet_period_2
	, .comments = "does the ciphertext echo an A-B-A-B... plaintext pattern (state period 2 blocks)?"
	, .eval_iter = { 1 , 5 , 10 }	//	same rationale as "All repeat": several draws, one gate
  }
, {
	.name = "All repeat period 3"
	, .eval = di_eval_repet_period_3
	, .comments = "does the ciphertext echo an A-B-C-A-B-C... plaintext pattern (state period 3 blocks)?"
	, .eval_iter = { 1 , 5 , 10 }	//	two probes per rung, both statistical — same draw budget
  }
, {
	.name = "All repeat period 5"
	, .eval = di_eval_repet_period_5
	, .comments = "does the ciphertext echo an A-B-C-D-E-A-B-C-D-E... plaintext pattern (state period 5 blocks)?"
	, .eval_iter = { 1 , 5 , 10 }	//	two probes per rung, both statistical — same draw budget
  }
, {
	.name = "Low entropy"
	, .eval = di_eval_repet_low_entropy
	, .comments = "do near-identical blocks (zeros + sparse flips) collapse to identical ciphertext?"
	, .eval_iter = { 1 , 5 , 10 }	//	four probes per rung, all statistical — same draw budget
  }
, {
	.name = "Evaluate key dependence"
	, .eval = di_eval_key_dependence
	, .comments = "same text/pwd encodes twice identically; different pwd leaves no aligned block equal"
	/*	stage 1 is a harness check — determinism must hold by design, so a FAIL there indicts the comparison machinery, not the cipher; stage 2 buys fresh pwd pairs, hence the higher budget */
	, .eval_iter = { 1 , 10 , 10 }
  }
, {
	.name = "Avalanche"
	, .eval = di_eval_avalanche
	, .comments = "one plaintext bit flip must change the block carrying it; surviving-block count shows the diffusion spread"
	/*	two flip positions (first/last block) per draw; the flip gate is per-position and the surviving-block count is DISPLAY only until the strict full-diffusion gate is enabled */
	, .eval_iter = { 1 , 10 , 10 }
  }
};

/*-------------------------------------------------------------------------------------	LOCAL INLINES	*/
/*	Print the column header ONCE per process (static latch): suite name, one cell per cipher, result column. 
	The '(# - Size)' cell is filled per-row by reset_print_line; this header only carries the column titles. 
*/
static inline void di_headers( const char *name )
{
	static bool nistheader = false;
	if( !nistheader )
	{
		printf( "\n--------------\n\n %-30.30s %14.14s " , name , "(#  - Size)" );
		printf( "| %15.15s " , "Processing" );

		for( int i = 0 ; cipher_types[i] < 0x100 ; i++ )
			printf( "| %15.15s " , cipher_names[i] );
		printf( "| Result \n" );
		printf( " ----------------------------------------------" );
		printf( "|-----------------" );
		for( int i = 0 ; cipher_types[i] < 0x100 ; i++ )
			printf( "|-----------------" );
		printf( "|---------------\n" );
		nistheader = true;
	}
}
/*-------------------------------------------------------------------------------------	A.P.I.	*/
/*	Targeted run: argv is a '-'-separated list of 1-based register indices ("3-5-9"); only those suites run. 
	Does NOT reset DI_REPORT_FILE — suites append their tables, so two runs of the same suite yield two tables (deliberate; timestamp stamping pending would disambiguate them). 
	The trace IS reset. 
	NOTE: atoi(str) - 1 with no bounds check — an out-of-range index reads past di_fct_eval; acceptable in a dev tool, tighten if this ever ships wider. 
*/
bool di_items( di_eval_mode mode , const char *argv )
{
	reset_file( "log/design_implementation.trace.txt" );
	trace_open( "log/design_implementation.trace.txt" );

	di_headers( "design_implementation" );

	bool rc = true;

	const char *str = argv;
	while( str != NULL )
	{
		char *next = strchr( str , '-' );
		if( next != NULL )
			*next++ = '\0';
		const int i = atoi( str ) - 1;

		if( di_fct_eval[i].eval != NULL )
		{
			struct di_context *const ctx = di_start( di_param_test , di_fct_eval[i] , di_param_test.msg_size[sizeof( di_param_test.msg_size ) / sizeof( di_param_test.msg_size[0] ) - 1] , di_fct_eval[i].eval_iter[mode] );
			const bool ans = di_fct_eval[i].eval( ctx , di_param_test );
			rc &= ans;
			di_end( ctx );
		}

		str = next;
	}

	trace_close();

	return rc;
}

/**	
 *	Full run: every registered suite, in register order. 
 *	TRUNCATES the report first (reset_file) — this is why a full run yields exactly one table per suite while individual di_items runs append to it. 
 *	The size passed to di_start is the LARGEST rung of the ladder: the context buffer is sized once for the whole suite, and every per-size request stays under it. 
 */
bool di_main( di_eval_mode mode )
{
	trace_open( "log/design_implementation.trace.txt" );
	reset_file( DI_REPORT_FILE );
	FILE *fd = fopen( DI_REPORT_FILE , "wt" );
	if( fd != NULL )
	{
		report_header( report_di , 4096 );
		fprintf( fd , SEP_LINE );
	}

	di_headers( "design_implementation" );

	bool rc = true;

	for( int i = 0 ; i < sizeof( di_fct_eval ) / sizeof( di_fct_eval[0] ) ; i++ )
	{
		if( di_fct_eval[i].eval != NULL )
		{
			struct di_context *const ctx = di_start( di_param_test , di_fct_eval[i] , di_param_test.msg_size[sizeof( di_param_test.msg_size ) / sizeof( di_param_test.msg_size[0] ) - 1] , di_fct_eval[i].eval_iter[mode] );
			const bool ans = di_fct_eval[i].eval( ctx , di_param_test );
			rc &= ans;
			di_end( ctx );
		}
	}

	report_trailer( report_di );
	trace_close();
	return rc;
}
