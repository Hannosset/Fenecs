/*
 * Copyright 2027 Christophe Yves Marie Auguste Hannosset
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and limitations under the License.
 */
#include "regtest.h"

/*-------------------------------------------------------------------------------------	22. Benchmark: encrypt throughput	*/
TestCaseResult test_benchmark_encrypt_1KB( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "benchmark_encrypt_1KB";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	const size_t len = 1024;
	uint8_t *msg = malloc( len );
	TEST_ASSERT_NOT_NULL( msg , "malloc failed" );
	generate_test_data( msg , len , PATTERN_RANDOM );

	PlatformTimer timer;
	platform_timer_init( &timer );

	const int iterations = 50;
	for( int i = 0 ; i < iterations ; i++ )
	{
		HFENECS h = fenecs_create( FENECS_RT );
		if( h == NULL )
		{
			free( msg );
			TEST_ASSERT( 0 , "fenecs_create failed in benchmark" );
		}
		fenecs_read( h , pwd , msg , len );
		fenecs_close( &h );
	}

	double elapsed = platform_timer_elapsed_ms( &timer );
	double throughput = elapsed > 0 ? (iterations * len / 1024.0) / elapsed : 0.0;
	printf( "\n    %dx encrypt %zu bytes: %.3f ms (%.1f MB/s)\n" , iterations , len , elapsed , throughput );

	free( msg );
	return result;
}
TestCaseResult test_benchmark_encrypt_4KB( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "benchmark_encrypt_4KB";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	const size_t len = 4096;
	uint8_t *msg = malloc( len );
	TEST_ASSERT_NOT_NULL( msg , "malloc failed" );
	generate_test_data( msg , len , PATTERN_RANDOM );

	PlatformTimer timer;
	platform_timer_init( &timer );

	const int iterations = 50;
	for( int i = 0 ; i < iterations ; i++ )
	{
		HFENECS h = fenecs_create( FENECS_RT );
		if( h == NULL )
		{
			free( msg );
			TEST_ASSERT( 0 , "fenecs_create failed in benchmark" );
		}
		fenecs_read( h , pwd , msg , len );
		fenecs_close( &h );
	}

	double elapsed = platform_timer_elapsed_ms( &timer );
	double throughput = elapsed > 0 ? (iterations * len / 1024.0) / elapsed : 0.0;
	printf( "\n    %dx encrypt %zu kilobytes: %.3f ms (%.1f MB/s)\n" , iterations , len/1024 , elapsed , throughput );

	free( msg );
	return result;
}
TestCaseResult test_benchmark_encrypt_1MB( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "benchmark_encrypt_1MB";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	const size_t len = 1024 * 1024;
	uint8_t *msg = malloc( len );
	TEST_ASSERT_NOT_NULL( msg , "malloc failed" );
	generate_test_data( msg , len , PATTERN_RANDOM );

	PlatformTimer timer;
	platform_timer_init( &timer );

	const int iterations = 20;
	for( int i = 0 ; i < iterations ; i++ )
	{
		HFENECS h = fenecs_create( FENECS_RT );
		if( h == NULL )
		{
			free( msg );
			TEST_ASSERT( 0 , "fenecs_create failed in benchmark" );
		}
		fenecs_read( h , pwd , msg , len );
		fenecs_close( &h );
	}

	double elapsed = platform_timer_elapsed_ms( &timer );
	double throughput = elapsed > 0 ? (iterations * len / 1024.0) / elapsed : 0.0;
	printf( "\n    %dx encrypt %zu megabytes: %.3f ms (%.1f MB/s)\n" , iterations , len / (1024*1024) , elapsed , throughput );

	free( msg );
	return result;
}
TestCaseResult test_benchmark_encrypt_4MB( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "benchmark_encrypt_4MB";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	const size_t len = 4096 * 1024;
	uint8_t *msg = malloc( len );
	TEST_ASSERT_NOT_NULL( msg , "malloc failed" );
	generate_test_data( msg , len , PATTERN_RANDOM );

	PlatformTimer timer;
	platform_timer_init( &timer );

	const int iterations = 10;
	for( int i = 0 ; i < iterations ; i++ )
	{
		HFENECS h = fenecs_create( FENECS_RT );
		if( h == NULL )
		{
			free( msg );
			TEST_ASSERT( 0 , "fenecs_create failed in benchmark" );
		}
		fenecs_read( h , pwd , msg , len );
		fenecs_close( &h );
	}

	double elapsed = platform_timer_elapsed_ms( &timer );
	double throughput = elapsed > 0 ? (iterations * len / 1024.0) / elapsed : 0.0;
	printf( "\n    %dx encrypt %zu megabytes: %.3f ms (%.1f MB/s)\n" , iterations , len /(1024*1024) , elapsed , throughput );

	free( msg );
	return result;
}
