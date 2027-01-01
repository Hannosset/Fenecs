/**
 *  PROJECT Shangri-La Network
 *    @file nist.c
 *   @brief NIST statistical Test Main Entry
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
#include"benchmark.h"

/*-------------------------------------------------------------------------------------	EXTERNAL DECLARATION	*/
bool eval_frequency_monobit( const struct NistTestParams param , const eval_type type );
bool eval_block_frequency( const struct NistTestParams param , const eval_type type );
bool eval_runs_consecutive_bits( const struct NistTestParams param , const eval_type type );
bool eval_longest_runs_of_one( const struct NistTestParams param , const eval_type type );
bool eval_rank_distri_of_matrix( const struct NistTestParams param , const eval_type type );
bool eval_non_overlapping_template( const struct NistTestParams param , const eval_type type );
bool eval_overlapping_template( const struct NistTestParams param , const eval_type type );
bool eval_maurer_universal( const struct NistTestParams param , const eval_type type );
bool eval_approximate_entropy( const struct NistTestParams param , const eval_type type );
bool eval_cumulative_sums( const struct NistTestParams param , const eval_type type );
bool eval_random_excursions( const struct NistTestParams param , const eval_type type );
bool eval_random_excursion_variant( const struct NistTestParams param , const eval_type type );
bool eval_serial( const struct NistTestParams param , const eval_type type );
bool eval_linear_complexity( const struct NistTestParams param , const eval_type type );
bool eval_dft( const struct NistTestParams param , const eval_type type );
bool eval_lempel_ziv( const struct NistTestParams param , const eval_type type );

/*-------------------------------------------------------------------------------------	GLOBAL CONSTANTS	*/
/*	NIST SP800-22 STATISTICAL TEST	*/
// Массив всех тестов NIST: https://github.com/kravietz/nist-sts/tree/master
const NistTestParams nist_tests[] = {
	// 1. Frequency (Monobit) Test
	{"Freq. (Monobit)", 100, DEV_BIT_SIZE, CANONICAL_BIT_SIZE, CANONICAL_ITERATION, ALPHA, "Can use 64KB, practical testing uses larger sizes", eval_frequency_monobit , false },

	// 2. Block Frequency Test
	{"Block Frequency", 100,  DEV_BIT_SIZE, CANONICAL_BIT_SIZE, CANONICAL_ITERATION, ALPHA, "64KB recommended, practical testing uses larger sizes", eval_block_frequency , false },

	// 3. Runs Test
	{"Runs Test", 100, DEV_BIT_SIZE, CANONICAL_BIT_SIZE, CANONICAL_ITERATION, ALPHA, "Larger size improves accuracy", eval_runs_consecutive_bits , false },

	// 4. Longest Run Test
	{"Longest Run", 750000, DEV_BIT_SIZE , CANONICAL_BIT_SIZE, CANONICAL_ITERATION, ALPHA, "for smaller sizes", eval_longest_runs_of_one , false },

	// 5. Matrix Rank Test
	{"Matrix Rank", 38912, DEV_BIT_SIZE, CANONICAL_BIT_SIZE, CANONICAL_ITERATION, ALPHA, "Requires large data", eval_rank_distri_of_matrix , false },

	// 6. Non-overlapping Template Matching
	{"Non-overlap. Tmpl", 8256,  DEV_BIT_SIZE, CANONICAL_BIT_SIZE, CANONICAL_ITERATION , ALPHA, "Multiple templates required", eval_non_overlapping_template , false },
	// 7. Overlapping Template Matching
	{"Overlapping Tmpl", 1000000,  DEV_BIT_SIZE, CANONICAL_BIT_SIZE, CANONICAL_ITERATION, ALPHA, "Multiple templates required", eval_overlapping_template , false },

	// 8. Maurer's Universal Statistical Test
	{"Maurer Universal", 387840, DEV_BIT_SIZE, CANONICAL_BIT_SIZE, CANONICAL_ITERATION, ALPHA, "Very large data required", eval_maurer_universal , false },

	// 9. Approximate Entropy Test
	{"Approx. Entropy", 100000, DEV_BIT_SIZE, CANONICAL_BIT_SIZE, CANONICAL_ITERATION, ALPHA, "Multiple m-values required", eval_approximate_entropy , false },

	// 10. Cumulative Sums Test
	{"Cumulative Sums", 100, DEV_BIT_SIZE, CANONICAL_BIT_SIZE, CANONICAL_ITERATION, ALPHA, "Compute fwd and bwd cumulative sums p-values over 50 seq.", eval_cumulative_sums , false },

	// 11. Random Excursions Test
	{"Rand. Excursions", 1000000, DEV_BIT_SIZE, CANONICAL_BIT_SIZE, CANONICAL_ITERATION, ALPHA, "Multiple excursions required", eval_random_excursions , true },

	// 12. Random Excursions Variant Test
	{"Random Exc. Var.", 1000000, DEV_BIT_SIZE, CANONICAL_BIT_SIZE, CANONICAL_ITERATION, ALPHA, "Multiple excursions required", eval_random_excursion_variant , true },

	// 13. Serial Test
	{"Serial", 100,  DEV_BIT_SIZE, CANONICAL_BIT_SIZE, CANONICAL_ITERATION, ALPHA, "Multiple m-values required", eval_serial , false },

	// 14. Linear Complexity Test
	{"Lin. Complexity", 500000,  DEV_BIT_SIZE, CANONICAL_BIT_SIZE, CANONICAL_ITERATION, ALPHA, "", eval_linear_complexity , false },

	// 15. DFT Test
	{"DFT", 1000,  DEV_BIT_SIZE, CANONICAL_BIT_SIZE, CANONICAL_ITERATION, ALPHA, "Single pass", eval_dft , false }

	// 16. Lempel-Ziv
	, {"Lempel-Ziv", 1000,  DEV_BIT_SIZE, CANONICAL_BIT_SIZE, CANONICAL_ITERATION, ALPHA, "Single pass", eval_lempel_ziv  , true }
};

/*-------------------------------------------------------------------------------------	LOCAL FUNCTION	*/
/*-------------------------------------------------------------------------------------	API	*/
const NistTestParams *get_test_params( const char *test_name )
{
	for( size_t i = 0; i < NIST_TESTS_COUNT; i++ )
	{
		if( strcmp( nist_tests[i].test_name , test_name ) == 0 )
		{
			return &nist_tests[i];
		}
	}
	return NULL;
}
bool nist_items( const eval_type type , const size_t nist_iteration , const char *const argv )
{
	bool ans = true;

	trace_open( "log/nist.trace.txt" );
	reset_file( NIST_REPORT_FILE );
	nist_headers( "NIST SP800-22" );
	const char *str = argv;
	while( str != NULL )
	{
		char *next = strchr( str , '-' );
		if( next != NULL )
			*next++ = '\0';
		const int i = atoi( str ) - 1;
		if( nist_tests[i].eval != NULL )
		{
			NistTestParams param = nist_tests[i];
			param.iterations = nist_iteration;
			if( param.eval != NULL )
			{
				param.iterations = nist_iteration;
				ans &= param.eval( param , type );
			}
		}
		str = next;
	}

	trace_close();
	return ans;
}
bool nist_main( const eval_type type , const size_t nist_iteration )
{
	bool ans = true;

	trace_open( "log/nist.trace.txt" );
	nist_headers( "NIST SP800-22" );
	reset_file( NIST_REPORT_FILE );
	report_header( report_nist , type == recommended_size ? DEV_BIT_SIZE / 8 : CANONICAL_BIT_SIZE / 8 );
	for( int32_t i = 0; i < NIST_TESTS_COUNT; i++ )
	{
		NistTestParams param = nist_tests[i];
		if( param.eval != NULL )
		{
			param.iterations = nist_iteration;
			const bool rc = param.eval( param , type );
			if( ans )
				ans = rc;
		}
	}
	trace_close();
	report_trailer( report_nist );
	return ans;
}

