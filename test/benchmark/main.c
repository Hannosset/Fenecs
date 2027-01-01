/**
 *  PROJECT Shangri-La Network
 *    @file main.c
 *   @brief benchmarks main entry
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

/*-------------------------------------------------------------------------------------	PROTOTYPING	*/
bool trivium_nist_sp800_22_trivium( void );
bool run_verify_hash512( void );
bool nist_main( const eval_type type , const size_t nist_iteration );
bool nist_items( const eval_type type , const size_t nist_iteration , const char *const argv );
bool worst_case_nist_items( const size_t ms , const size_t iteration , const char *argv );
bool worst_case_main( const size_t ms , const size_t iteration );
bool cryptanalysis_items( ca_eval_mode mode , const char *argv );
bool cryptanalysis_main( ca_eval_mode mode );
bool di_items( ca_eval_mode mode , const char *argv );
bool di_main( ca_eval_mode mode );
bool performance_benchmark( void );

/*-------------------------------------------------------------------------------------	SAMPLE GENERTION	*/
static inline void genbintemplate( const uint8_t *const msg , const size_t ms )
{
	char tmp[100] = { 0 };
	sprintf( tmp , ".\\data\\0x%02x.bin" , msg[0] );
	FILE *fd = fopen( tmp , "wb" );
	if( fd != NULL )
	{
		fwrite( msg , sizeof( msg[0] ) , ms , fd );
		fclose( fd );
	}
}
/*-------------------------------------------------------------------------------------	ENTRY POINT	*/

#if !defined( EXCURSION_SELFTEST )
int main( int argc , char **argv )
{
	setlocale( LC_NUMERIC , "" );

	MAKE_DIR( "report" );
	MAKE_DIR( "log" );

	platform_init();
	secure_seed();
	size_t ms = 64 * 1024;
	size_t iteration = CANONICAL_ITERATION;
	eval_type type = recommended_size;
	ca_eval_mode mode = development;

	boolean rc = True;
	for( int32_t i = 0; rc && i < argc; i++ )
		if( strcmp( strlwr( argv[i] ) , "/min" ) == 0 )
			type = min_size;
		else if( strcmp( strlwr( argv[i] ) , "/max" ) == 0 )
			type = practical_size;
		else if( strcmp( strlwr( argv[i] ) , "/basic" ) == 0 )
			mode = basic;
		else if( strcmp( strlwr( argv[i] ) , "/publish" ) == 0 )
			mode = publish;
		else if( strstr( strlwr( argv[i] ) , "-iter=" ) != NULL || strstr( strlwr( argv[i] ) , "-ite=" ) != NULL )
		{
			char *s = strchr( argv[i] , '=' ) + 1;
			iteration = atoi( s );
		}
		else if( strstr( strlwr( argv[i] ) , "-ci" ) != NULL )
		{
			const char *k = strlwr( argv[i] ) + 3;
			nr_corpus_loop = atoi( k );
		}
		else if( argv[i][0] == '-' && strstr( strlwr( argv[i] ) , "b" ) != NULL )
		{
			const char *k = strlwr( argv[i] );
			if( strstr( k , "kb" ) == NULL && strstr( k , "mb" ) == NULL && strstr( k , "b" ) == NULL && atoi( k ) - 1 < NIST_TESTS_COUNT )
			{
				const NistTestParams param = nist_tests[atoi( &argv[i][1] ) - 1];
				if( param.eval != NULL )
				{
					param.eval( param , type );
				}
			}
			else
			{
				ms = 1;
				char *s = NULL;
				if( (s = strstr( k , "kb" )) != NULL )
					ms = 1024;
				else if( (s = strstr( k , "mb" )) != NULL )
					ms = 1024 * 1024;
				else s = strstr( k , "b" );

				if( s )
					*s = '\0';
				ms *= (size_t)strtoull( k + 1 , NULL , 10 );
			}
		}

	for( int32_t i = 0; i < argc; i++ )
		if( strcmp( strlwr( argv[i] ) , "kat" ) == 0 )
		{
			trace_open( "log/KAT.trace.txt" );
			printf( "\n---=== TRIVIUM core ===---\n\n" );
			rc = trivium_nist_sp800_22_trivium();
			printf( "\n---=== HASH512 hash512 vs official SHA-512 (FIPS 180-4) ===---\n\n" );
			rc &= run_verify_hash512();
		}

		else if( strcmp( strlwr( argv[i] ) , "nist" ) == 0 )
			rc = nist_main( type , iteration );
		else if( strstr( strlwr( argv[i] ) , "nist-" ) != NULL )
			rc = nist_items( type , iteration , strchr( argv[i] , '-' ) + 1 );

		else if( strcmp( strlwr( argv[i] ) , "corpus" ) == 0 )
			rc = corpus_main( ms );
		else if( strstr( strlwr( argv[i] ) , "corpus-" ) != NULL )
			rc = corpus_nist_items( ms , strchr( argv[i] , '-' ) + 1 );

		else if( strcmp( strlwr( argv[i] ) , "worst_case" ) == 0 )
			rc = worst_case_main( ms , iteration );
		else if( strstr( strlwr( argv[i] ) , "worst_case-" ) != NULL )
			rc = worst_case_nist_items( ms , iteration , strchr( argv[i] , '-' ) + 1 );

		else if( strcmp( strlwr( argv[i] ) , "ca" ) == 0 )
			rc = cryptanalysis_main( mode  );
		else if( strstr( strlwr( argv[i] ) , "ca-" ) != NULL )
			rc = cryptanalysis_items( mode , strchr( argv[i] , '-' ) + 1 );

		else if( strcmp( strlwr( argv[i] ) , "di" ) == 0 )
			rc = di_main( mode  );
		else if( strstr( strlwr( argv[i] ) , "di-" ) != NULL )
			rc = di_items( mode , strchr( argv[i] , '-' ) + 1 );

		else if( strcmp( strlwr( argv[i] ) , "perf" ) == 0 )
			rc = performance_benchmark();

	trace_close();

	if( rc )
		printf( "\n<Test SUCCESSFUL>\n" );
	else
		printf( "\n<Test FCT_FAILED>\n" );
	puts( "\t<press key to close>" );
	getchar();

	return 0;
}
#endif