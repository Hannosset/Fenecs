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
 /**
 * @file fenecs_test_framework.c
 * @brief Test framework implementation
 */

#include "regtest.h"

void test_suite_init( TestSuite *suite , const char *name )
{
	suite->suite_name = name;
	suite->count = 0;
	printf( "\n" );
	printf( "============================================================\n" );
	printf( "  %s\n" , name );
	printf( "  Platform: %s\n" , PLATFORM_NAME );
	printf( "============================================================\n\n" );
}

void test_suite_register( TestSuite *suite , const char *name , TestFunction func , const char *desc , bool critical )
{
	if( suite->count >= MAX_TESTS )
	{
		fprintf( stderr , "Error: Maximum tests exceeded\n" );
		return;
	}
	suite->tests[suite->count].name = name;
	suite->tests[suite->count].func = func;
	suite->tests[suite->count].description = desc;
	suite->tests[suite->count].critical = critical;
	suite->count++;
}

int test_suite_run( TestSuite *suite , TestSuiteStats *stats )
{
	memset( stats , 0 , sizeof( TestSuiteStats ) );
	PlatformTimer timer;
	platform_timer_init( &timer );

	printf( "Running %d tests...\n\n" , suite->count );
	printf( "%-4s %-40s %-10s %10s\n" , "No." , "Test Name" , "Result" , "Time(ms)" );
	printf( "--------------------------------------------------------------------\n" );

	for( int i = 0; i < suite->count; i++ )
	{
		PlatformTimer test_timer;
		platform_timer_init( &test_timer );

		TestCaseResult result = suite->tests[i].func();
		result.duration_ms = platform_timer_elapsed_ms( &test_timer );
		result.name = suite->tests[i].name;

		stats->total++;
		stats->total_time_ms += result.duration_ms;

		const char *result_str;
		switch( result.result )
		{
			case TEST_RESULT_PASS:
				result_str = "PASS";
				stats->passed++;
				break;
			case TEST_RESULT_FAIL:
				result_str = "FAIL";
				stats->failed++;
				break;
			case TEST_RESULT_SKIP:
				result_str = "SKIP";
				stats->skipped++;
				break;
			case TEST_RESULT_ERROR:
				result_str = "ERROR";
				stats->errors++;
				break;
			default:
				result_str = "UNKNOWN";
		}

		if( result.duration_ms > 1000 )
			printf( "%-4d %-40s %-10s %6d,%03d\n" , i + 1 , suite->tests[i].name , result_str , (int)(result.duration_ms / 1000) , (int)(result.duration_ms) % 1000 );
		else if( (int)result.duration_ms > 0 )
			printf( "%-4d %-40s %-10s % 10d\n" , i + 1 , suite->tests[i].name , result_str , (int)result.duration_ms );
		else
			printf( "%-4d %-40s %-10s        < 1\n" , i + 1 , suite->tests[i].name , result_str );

		if( result.result != TEST_RESULT_PASS && strlen( result.error_msg ) > 0 )
		{
			printf( "     Error: %s\n" , result.error_msg );
			printf( "     Location: %s:%d\n" , result.file_name , result.line_number );
		}

		if( suite->tests[i].critical && result.result != TEST_RESULT_PASS )
		{
			printf( "\nCritical test failed. Stopping suite.\n" );
			break;
		}
	}

	printf( "------------------------------------------------------------\n" );
	return (stats->failed == 0 && stats->errors == 0) ? 0 : 1;
}

void test_suite_print_results( TestSuite *suite , TestSuiteStats *stats )
{
	(void)suite;
	printf( "\n" );
	printf( "Test Summary:\n" );
	printf( "  Total:   %d\n" , stats->total );
	printf( "  Passed:  %d (%.1f%%)\n" , stats->passed , stats->total > 0 ? (100.0 * stats->passed / stats->total) : 0 );
	printf( "  Failed:  %d\n" , stats->failed );
	printf( "  Skipped: %d\n" , stats->skipped );
	printf( "  Errors:  %d\n" , stats->errors );
	printf( "  Time:    %.3f ms\n" , stats->total_time_ms );
	printf( "============================================================\n\n" );
}

void test_suite_cleanup( TestSuite *suite )
{
	(void)suite;
	/* Cleanup temporary files */
	platform_delete_file( "test_temp_fenecs.bin" );
}

void generate_test_password( uint64_t pwd[8] , const char *seed )
{
	size_t len = strlen( seed );
	for( int i = 0; i < 8; i++ )
	{
		pwd[i] = 0;
		for( int j = 0; j < 8; j++ )
		{
			size_t idx = (i * 8 + j) % (len + 1);
			uint8_t val = (uint8_t)(seed[idx] ^ (i * 37) ^ (j * 17) ^ (i * j * 5));
			pwd[i] |= ((uint64_t)val) << (j * 8);
		}
	}
}

void generate_test_data( uint8_t *buffer , size_t len , int pattern )
{
	switch( pattern )
	{
		case PATTERN_ZEROS:
			memset( buffer , 0 , len );
			break;
		case PATTERN_ONES:
			memset( buffer , 0xFF , len );
			break;
		case PATTERN_SEQUENCE:
			for( size_t i = 0; i < len; i++ )
				buffer[i] = (uint8_t)(i & 0xFF);
			break;
		case PATTERN_RANDOM:
			for( size_t i = 0; i < len; i++ )
				buffer[i] = (uint8_t)(platform_random() % 256);
			break;
		case PATTERN_ALTERNATE:
			for( size_t i = 0; i < len; i++ )
				buffer[i] = (i % 2) ? 0x55 : 0xAA;
			break;
		case PATTERN_TEXT:
			memcpy( buffer , "The quick brown fox jumps over the lazy dog. " , 43 );
			for( size_t i = 43; i < len; i++ )
				buffer[i] = buffer[i % 43];
			break;
		default:
			memset( buffer , 0 , len );
	}
}

void generate_random_data( uint8_t *buffer , size_t len )
{
	generate_test_data( buffer , len , PATTERN_RANDOM );
}

int compare_data( const void *a , const void *b , size_t len )
{
	return memcmp( a , b , len ) == 0;
}

void print_hex_dump( const char *label , const uint8_t *data , size_t len )
{
	printf( "%s (%zu bytes):\n" , label , len );
	for( size_t i = 0; i < len && i < 64; i++ )
	{
		printf( "%02X " , data[i] );
		if( (i + 1) % 16 == 0 ) printf( "\n" );
	}
	if( len > 64 ) printf( "... (%zu more bytes)\n" , len - 64 );
	printf( "\n" );
}

boolean print_driver( HFENECS hfenecs )
{
	boolean ans = True;

	RC_HANDLE rc;

	uint16_t state = 0;
	uint32_t param32 = 0;
	uint64_t param64 = 0;
	rc = fenecs_ioctl( hfenecs , FNC_IOCTL_GET_STATE , &state , sizeof( state ) );
	if( !RC_SUCCESS( rc ) )
	{
		puts( "\t*** IOCTL FNC_IOCTL_GET_STATE failed" );
		ans = False;
	}
	else
	{
		printf( "\nioctl                 FNC_IOCTL_GET_STATE -> " );
		if( (state & FNC_CRYPTED) == FNC_CRYPTED )
			printf( "FNC_CRYPTED, " );
		if( (state & FNC_UNKNOWN) == FNC_UNKNOWN )
			printf( "FNC_UNKNOWN, " );
		if( (state & FNC_VALID) == FNC_VALID )
			printf( "FNC_VALID, " );
		if( (state & FNC_INVALID) == FNC_INVALID )
			printf( "FNC_INVALID, " );
		printf( "\n" );
	}

	rc = fenecs_ioctl( hfenecs , FNC_IOCTL_GET_DRIVER_SIZE , &param64 , sizeof( param64 ) );
	if( !RC_SUCCESS( rc ) )
	{
		puts( "\t*** IOCTL FNC_IOCTL_GET_DRIVER_SIZE failed" );
		ans = False;
	}
	else
		printf( "ioctl              FNC_IOCTL_GET_DRIVER_SIZE -> %lld\n" , param64 );

	uint64_t datalen = 0;
	uint16_t feistelBlockSize = 1;
	uint64_t msglen = 0;
	if( (state & FNC_INVALID) == 0 )
	{
		rc = fenecs_ioctl( hfenecs , FNC_IOCTL_GET_MSGLEN , &msglen , sizeof( msglen ) );
		if( !RC_SUCCESS( rc ) )
		{
			puts( "\t*** IOCTL FNC_IOCTL_GET_MSGLEN failed" );
			ans = False;
		}
		else
			printf( "ioctl                FNC_IOCTL_GET_MSGLEN -> %lld\n" , msglen );

		rc = fenecs_ioctl( hfenecs , FNC_IOCTL_GET_DATALEN , &datalen , sizeof( datalen ) );
		if( !RC_SUCCESS( rc ) )
		{
			puts( "\t*** IOCTL FNC_IOCTL_GET_DATALEN failed" );
			ans = False;
		}
		else
			printf( "ioctl               FNC_IOCTL_GET_DATALEN -> %lld\n" , datalen );

		rc = fenecs_ioctl( hfenecs , FNC_IOCTL_GET_FEISTEL_BLK_SIZE , &feistelBlockSize , sizeof( feistelBlockSize ) );
		if( !RC_SUCCESS( rc ) )
		{
			puts( "\t*** IOCTL FNC_IOCTL_GET_FEISTEL_BLK_SIZE failed" );
			ans = False;
		}
		else
			printf( "ioctl      FNC_IOCTL_GET_FEISTEL_BLK_SIZE -> %d\n" , feistelBlockSize );

		uint64_t hash[8] = { 0 };
		rc = fenecs_ioctl( hfenecs , FNC_IOCTL_GET_MAC , hash , sizeof( hash ) );
		if( !RC_SUCCESS( rc ) )
		{
			puts( "\t*** IOCTL FNC_IOCTL_GET_MAC failed" );
			ans = False;
		}
		else
		{
			printf( "ioctl       FNC_IOCTL_GET_MAC [] -> " );
			for( int i = 0 ; i < sizeof( hash ) / sizeof( hash[0] ) ; i++ )
				printf( "%08llx, " , hash[i] );
			putchar( '\n' );
		}
	}

	rc = fenecs_ioctl( hfenecs , FNC_IOCTL_GET_ROUNDING , &param32 , sizeof( param32 ) );
	if( !RC_SUCCESS( rc ) )
	{
		puts( "\t*** IOCTL FNC_IOCTL_GET_ROUNDING failed" );
		ans = False;
	}
	else
		printf( "ioctl              FNC_IOCTL_GET_ROUNDING -> %d\n" , param32 );

	uint8_t param8;
	rc = fenecs_ioctl( hfenecs , FNC_IOCTL_GET_FLAGS , &param8 , sizeof( param8 ) );
	if( !RC_SUCCESS( rc ) )
	{
		puts( "\t***    IOCTL FNC_IOCTL_GET_FLAGS failed" );
		ans = False;
	}
	else
		printf( "ioctl      FNC_IOCTL_GET_FLAGS -> 0x%02x\n" , param8 );
	return ans;

	uint64_t *dataPtr = NULL;
	rc = fenecs_ioctl( hfenecs , FNC_IOCTL_GET_DATAPTR , &dataPtr , sizeof( dataPtr ) );
	if( !RC_SUCCESS( rc ) )
	{
		puts( "\t*** IOCTL FNC_IOCTL_GET_DATAPTR failed" );
		ans = False;
	}
	else
	{
		printf( "ioctl  FNC_IOCTL_GET_DATAPTR -> %p =" , dataPtr );

		const char *const str = (char *)dataPtr;
		if( (state & FNC_CRYPTED) == FNC_CRYPTED )
			for( int i = 0 ; i < 512 && i < datalen * feistelBlockSize ; i++ )
			{
				if( str[i] != '\n' && str[i] != '\t' && str[i] < ' ' )
					printf( "'0X%02.2X'" , str[i] );
				else
					printf( "%c" , str[i] );
			}
		else
			for( size_t i = 0 ; i < 512 && i < msglen ; i++ )
			{
				if( str[i] != '\n' && str[i] != '\t' && str[i] < ' ' )
					printf( "'0X%02.2X'" , str[i] );
				else
					printf( "%c" , str[i] );
			}
		putchar( '\n' );
	}
}