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

const uint64_t DataSize[] = { 16i64 , 256i64,  1024i64 , 4096i64 , 16i64 * 1024i64, 64i64 * 1024i64,256i64 * 1024i64, 1024i64 * 1024i64 };
#define ITER_TEST	10
const char *progress = "-\\|/";

/*-------------------------------------------------------------------------------------	43. evaluate the latency with no diffusion, permutation and no loop	*/
TestCaseResult test_special_0_0_0( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "Special base latency over 10 tests of various size 16B, 256B, 1024B, 4KB, 16KB, 64KB, 256KB, 1MB";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	double total_elapsed = 0 ;
	uint64_t total_len = 0;
	for( int i = 0 , count = 0; i < sizeof( DataSize ) / sizeof( DataSize[0] ) ; i++ )
	{
		for( int k = 0 ; k < ITER_TEST ; k++ )
		{
			printf( "%c\b" , progress[count++ % 4] );
			const size_t len = DataSize[i];
			uint8_t *msg = malloc( len );
			TEST_ASSERT_NOT_NULL( msg , "malloc failed" );
			generate_test_data( msg , len , PATTERN_RANDOM );
			total_len += len;

			HFENECS h = fenecs_create( FENECS );
			if( h == NULL )
			{
				free( msg );
				TEST_ASSERT( 0 , "fenecs_create failed in benchmark" );
			}
			uint32_t norounding = 0;
			fenecs_ioctl( h , FNC_IOCTL_SET_ROUNDING , &norounding , sizeof( norounding ) );
			{
				uint8_t flag = 0;
				fenecs_ioctl( h , FNC_IOCTL_GET_FLAGS , &flag , sizeof( flag ) );
				flag &= ~(FENECS_FLAG_SIDE_CHANNEL | FENECS_MSG_DIFFUSION_ACTIVATE | FENECS_PERM_ACTIVATE | FENECS_FSTL_ACTIVATE);
				fenecs_ioctl( h , FNC_IOCTL_SET_FLAGS , &flag , sizeof( flag ) );
			}

			PlatformTimer timer;
			platform_timer_init( &timer );
			fenecs_read( h , pwd , msg , len );
			total_elapsed += platform_timer_elapsed_ms( &timer );

			fenecs_close( &h );
			free( msg );
		}
	}
	const double elapsed = total_elapsed / (ITER_TEST * (sizeof( DataSize ) / sizeof( DataSize[0] )));
	double throughput = elapsed > 0 ? (total_len / 1024.0) / total_elapsed : 0.0;
	printf( "\n    %lldx encrypt %zu MB: %.3f ms (%.1f MB/s)\n" , ITER_TEST * (sizeof( DataSize ) / sizeof( DataSize[0] )) , total_len / (1024 * 1024) , elapsed , throughput );

	return result;
}
/*-------------------------------------------------------------------------------------	43. evaluate the latency of the diffusion	*/
TestCaseResult test_special_1_0_0( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "Special DIFFUSION latency over 10 tests of various size 16B, 256B, 1024B, 4KB, 16KB, 64KB, 256KB, 1MB";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	double total_elapsed = 0 ;
	uint64_t total_len = 0;
	for( int i = 0 , count = 0; i < sizeof( DataSize ) / sizeof( DataSize[0] ) ; i++ )
	{
		for( int k = 0 ; k < ITER_TEST ; k++ )
		{
			printf( "%c\b" , progress[count++ % 4] );
			const size_t len = DataSize[i];
			uint8_t *msg = malloc( len );
			TEST_ASSERT_NOT_NULL( msg , "malloc failed" );
			generate_test_data( msg , len , PATTERN_RANDOM );
			total_len += len;

			HFENECS h = fenecs_create( FENECS );
			if( h == NULL )
			{
				free( msg );
				TEST_ASSERT( 0 , "fenecs_create failed in benchmark" );
			}
			uint32_t norounding = 0;
			fenecs_ioctl( h , FNC_IOCTL_SET_ROUNDING , &norounding , sizeof( norounding ) );
			{
				uint8_t flag = 0;
				fenecs_ioctl( h , FNC_IOCTL_GET_FLAGS , &flag , sizeof( flag ) );
				flag &= ~(FENECS_FLAG_SIDE_CHANNEL | FENECS_PERM_ACTIVATE | FENECS_FSTL_ACTIVATE);
				fenecs_ioctl( h , FNC_IOCTL_SET_FLAGS , &flag , sizeof( flag ) );
			}

			PlatformTimer timer;
			platform_timer_init( &timer );
			fenecs_read( h , pwd , msg , len );
			total_elapsed += platform_timer_elapsed_ms( &timer );

			fenecs_close( &h );
			free( msg );
		}
	}
	const double elapsed = total_elapsed / (ITER_TEST * (sizeof( DataSize ) / sizeof( DataSize[0] )));
	double throughput = elapsed > 0 ? (total_len / 1024.0) / total_elapsed : 0.0;
	printf( "\n    %lldx encrypt %zu MB: %.3f ms (%.1f MB/s)\n" , ITER_TEST * (sizeof( DataSize ) / sizeof( DataSize[0] )) , total_len / (1024 * 1024) , elapsed , throughput );

	return result;
}
/*-------------------------------------------------------------------------------------	43. evaluate the latency of the permutation	*/
TestCaseResult test_special_0_1_0( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "Special PERMUTATION latency over 10 tests of various size 16B, 256B, 1024B, 4KB, 16KB, 64KB, 256KB, 1MB";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	double total_elapsed = 0 ;
	uint64_t total_len = 0;
	for( int i = 0 , count = 0; i < sizeof( DataSize ) / sizeof( DataSize[0] ) ; i++ )
	{
		for( int k = 0 ; k < ITER_TEST ; k++ )
		{
			printf( "%c\b" , progress[count++ % 4] );
			const size_t len = DataSize[i];
			uint8_t *msg = malloc( len );
			TEST_ASSERT_NOT_NULL( msg , "malloc failed" );
			generate_test_data( msg , len , PATTERN_RANDOM );
			total_len += len;

			HFENECS h = fenecs_create( FENECS );
			if( h == NULL )
			{
				free( msg );
				TEST_ASSERT( 0 , "fenecs_create failed in benchmark" );
			}
			uint32_t norounding = 0;
			fenecs_ioctl( h , FNC_IOCTL_SET_ROUNDING , &norounding , sizeof( norounding ) );
			{
				uint8_t flag = 0;
				fenecs_ioctl( h , FNC_IOCTL_GET_FLAGS , &flag , sizeof( flag ) );
				flag &= ~(FENECS_FLAG_SIDE_CHANNEL | FENECS_MSG_DIFFUSION_ACTIVATE | FENECS_FSTL_ACTIVATE);
				fenecs_ioctl( h , FNC_IOCTL_SET_FLAGS , &flag , sizeof( flag ) );
			}

			PlatformTimer timer;
			platform_timer_init( &timer );
			fenecs_read( h , pwd , msg , len );
			total_elapsed += platform_timer_elapsed_ms( &timer );

			fenecs_close( &h );
			free( msg );
		}
	}
	const double elapsed = total_elapsed / (ITER_TEST * (sizeof( DataSize ) / sizeof( DataSize[0] )));
	double throughput = elapsed > 0 ? (total_len / 1024.0) / total_elapsed : 0.0;
	printf( "\n    %lldx encrypt %zu MB: %.3f ms (%.1f MB/s)\n" , ITER_TEST * (sizeof( DataSize ) / sizeof( DataSize[0] )) , total_len / (1024 * 1024) , elapsed , throughput );

	return result;
}
/*-------------------------------------------------------------------------------------	43. evaluate the latency of the feistel	*/
TestCaseResult test_special_0_0_1( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "Special FEISTEL latency over 10 tests of various size 16B, 256B, 1024B, 4KB, 16KB, 64KB, 256KB, 1MB";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	double total_elapsed = 0 ;
	uint64_t total_len = 0;
	for( int i = 0 , count = 0; i < sizeof( DataSize ) / sizeof( DataSize[0] ) ; i++ )
	{
		for( int k = 0 ; k < ITER_TEST ; k++ )
		{
			printf( "%c\b" , progress[count++ % 4] );
			const size_t len = DataSize[i];
			uint8_t *msg = malloc( len );
			TEST_ASSERT_NOT_NULL( msg , "malloc failed" );
			generate_test_data( msg , len , PATTERN_RANDOM );
			total_len += len;

			HFENECS h = fenecs_create( FENECS );
			if( h == NULL )
			{
				free( msg );
				TEST_ASSERT( 0 , "fenecs_create failed in benchmark" );
			}
			uint32_t norounding = 0;
			fenecs_ioctl( h , FNC_IOCTL_SET_ROUNDING , &norounding , sizeof( norounding ) );
			{
				uint8_t flag = 0;
				fenecs_ioctl( h , FNC_IOCTL_GET_FLAGS , &flag , sizeof( flag ) );
				flag &= ~(FENECS_FLAG_SIDE_CHANNEL | FENECS_MSG_DIFFUSION_ACTIVATE | FENECS_PERM_ACTIVATE );
				fenecs_ioctl( h , FNC_IOCTL_SET_FLAGS , &flag , sizeof( flag ) );
			}

			PlatformTimer timer;
			platform_timer_init( &timer );
			fenecs_read( h , pwd , msg , len );
			total_elapsed += platform_timer_elapsed_ms( &timer );

			fenecs_close( &h );
			free( msg );
		}
	}
	const double elapsed = total_elapsed / (ITER_TEST * (sizeof( DataSize ) / sizeof( DataSize[0] )));
	double throughput = elapsed > 0 ? (total_len / 1024.0) / total_elapsed : 0.0;
	printf( "\n    %lldx encrypt %zu MB: %.3f ms (%.1f MB/s)\n" , ITER_TEST * (sizeof( DataSize ) / sizeof( DataSize[0] )) , total_len / (1024 * 1024) , elapsed , throughput );

	return result;
}
