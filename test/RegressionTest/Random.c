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

/*-------------------------------------------------------------------------------------	29. Random sizes: 50 iterations	*/
TestCaseResult test_rand_sizes( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "rand_sizes_50";

	uint32_t types[] = { FENECS , FENECS_LIGHT };
	int fail = 0;

	for( int i = 0 ; i < 50 && !fail ; i++ )
	{
		/*	Random size between 1 and 4096 */
		size_t len = (platform_random() % 4096) + 1;
		uint32_t type = types[platform_random() % 2];

		uint8_t *msg = malloc( len );
		if( msg == NULL )
		{
			fail = 1; break;
		}
		generate_test_data( msg , len , PATTERN_RANDOM );

		if( _do_roundtrip( type , g_seed , msg , len ) != 0 )
			fail = 1;

		free( msg );
	}

	TEST_ASSERT( !fail , "random size round-trip failed" );
	return result;
}

/*-------------------------------------------------------------------------------------	30. Random password + random pattern	*/
TestCaseResult test_rand_pwd_pattern( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "rand_pwd_pattern_30";

	char seed_buf[32];
	int patterns[] = { PATTERN_ZEROS , PATTERN_ONES , PATTERN_SEQUENCE ,
					   PATTERN_RANDOM , PATTERN_ALTERNATE , PATTERN_TEXT };
	int fail = 0;

	for( int i = 0 ; i < 30 && !fail ; i++ )
	{
		snprintf( seed_buf , sizeof( seed_buf ) , "rand_seed_%u_%d" ,
			platform_random() , i );
		int pattern = patterns[platform_random() % 6];

		uint8_t msg[512];
		generate_test_data( msg , sizeof( msg ) , pattern );

		if( _do_roundtrip( FENECS , seed_buf , msg , sizeof( msg ) ) != 0 )
			fail = 1;
	}

	TEST_ASSERT( !fail , "random pwd/pattern round-trip failed" );
	return result;
}

/*-------------------------------------------------------------------------------------	31. Random IOCTL parameter modification	*/
TestCaseResult test_rand_ioctl_params( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "rand_ioctl_params_20";

	int fail = 0;

	for( int i = 0 ; i < 20 && !fail ; i++ )
	{
		HFENECS h = fenecs_create(FENECS );
		if( h == NULL )
		{
			fail = 1; break;
		}

		uint64_t pwd[8] = { 0 };
		generate_test_password( pwd , g_seed );

		uint8_t msg[256];
		generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

		RC_HANDLE rc = fenecs_read( h , pwd , msg , sizeof( msg ) );
		if( RC_FAILURE( rc ) )
		{
			fenecs_close( &h ); fail = 1; break;
		}

		void *dec = NULL;
		size_t dec_len = 0;
		rc = fenecs_write( h , pwd , &dec , &dec_len );
		fenecs_close( &h );

		if( RC_FAILURE( rc ) || dec == NULL )
		{
			fail = 1; break;
		}
		if( dec_len != sizeof( msg ) || memcmp( dec , msg , sizeof( msg ) ) != 0 )
		{
			free( dec ); fail = 1; break;
		}
		free( dec );
	}

	TEST_ASSERT( !fail , "random IOCTL params round-trip failed" );
	return result;
}
