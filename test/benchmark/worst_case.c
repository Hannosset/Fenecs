/**
 *  PROJECT Shangri-La Network
 *    @file worst_case.c
 *   @brief Worst cases evaluating NIST over 256 buffers of identical values 0x00, 0x01,....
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

/*-------------------------------------------------------------------------------------	LOCAL CONSTANTS	*/
/*-------------------------------------------------------------------------------------	MACRO DEFINITION	*/
/*-------------------------------------------------------------------------------------	LOCAL VARIABLES	*/
static int counter = 0;
/*-------------------------------------------------------------------------------------	GLOBAL VARIABLES	*/
size_t( *worst_case_fill_hook )(uint8_t *dst , size_t len) = NULL;	
/*-------------------------------------------------------------------------------------	LOCAL FUNCTIONS	*/
static size_t worst_case_fill_impl( uint8_t *dst , size_t len )
{
	memset( dst , (uint8_t)counter++ % 256 , len );
	return len;
}
static void worst_case_setup( void )
{
	counter = 0;
	worst_case_fill_hook = worst_case_fill_impl;	/* declared in framework.h */
}
/*-------------------------------------------------------------------------------------	API	*/
bool worst_case_nist_items( const size_t ms , const size_t iteration , const char *argv )
{
	reset_file( NIST_WORST_CASE_REPORT_FILE );
	trace_open( "log/worst-case.trace.txt" );

	worst_case_setup();
	nist_headers("SP800-22 WORST-CASE");
	const char *str = argv;
	while( str != NULL )
	{
		char *next = strchr( str , '-' );
		if( next != NULL )
			*next++ = '\0';
		const int i = atoi( str ) - 1;
		if( nist_tests[i].eval != NULL )
		{
			struct NistTestParams nist_corpus = nist_tests[i];
			nist_corpus.iterations = iteration == CANONICAL_ITERATION ? 256 : iteration;
			nist_corpus.recommended_data_size_bits = ms * 8;

			nist_tests[i].eval( nist_corpus , recommended_size );
		}
		str = next;
	}
	
	trace_close();

	return true;
}
bool worst_case_main( const size_t ms , const size_t iteration )
{
	reset_file( NIST_WORST_CASE_REPORT_FILE );

	worst_case_setup();

	trace_open( "log/worst-case.trace.txt" );
	nist_headers("SP800-22 WORST-CASE");
	
	bool ans = true;
 
	report_header( report_worst_case , ms );

	for( int i = 0; (size_t)i < NIST_TESTS_COUNT; i++ )
	{
		if( nist_tests[i].eval != NULL )
		{
			struct NistTestParams nist_corpus = nist_tests[i];
			nist_corpus.iterations = iteration == CANONICAL_ITERATION ? 256 : iteration;
			nist_corpus.recommended_data_size_bits = ms * 8;
			const bool rc = nist_tests[i].eval( nist_corpus , recommended_size );
			if( ans )
				ans = rc;
		}
	

	}
	trace_close();
	report_trailer( report_worst_case );

	corpus_fill_hook = NULL;				/* back to random input for anything that follows */
	return ans;
}
