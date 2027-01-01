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

/*-------------------------------------------------------------------------------------	32. Stress: 500 encrypt/decrypt cycles	*/
TestCaseResult test_stress_500_cycles( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "stress_500_cycles";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , g_seed );

	uint8_t msg[256];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

	int fail = 0 , i;
	for( i = 0 ; i < 500 && !fail ; i++ )
	{
		HFENECS h = fenecs_create( FENECS );
		if( h == NULL )
		{
			fail = 1; break;
		}

		RC_HANDLE rc = fenecs_read( h , pwd , msg , sizeof( msg ) );
		if( RC_FAILURE( rc ) )
		{
			fenecs_close( &h ); fail = 1;
			printf( "**** fenecs_read() fails with %x\n" , (uint32_t)(rc & 0xffffffff) );
			break;
		}

		void *dec = NULL;
		size_t dec_len = 0;
		rc = fenecs_write( h , pwd , &dec , &dec_len );
		fenecs_close( &h );

		if( RC_FAILURE( rc ) )
		{
			printf( "**** fenecs_write() fails with %x\n" , (uint32_t)(rc & 0xffffffff) );
			fail = 1;
			break;
		}
		if( dec_len != sizeof( msg ) || memcmp( dec , msg , sizeof( msg ) ) != 0 )
		{
			free( dec ); fail = 1;
			if( dec_len != sizeof( msg ) )
				printf( "**** dec_len [%lld] != sizeof( msg ) [%lld]\n" , dec_len , sizeof( msg ) );
			if( memcmp( dec , msg , sizeof( msg ) ) != 0 )
				printf( "**** dec != msg\n" );
			break;
		}
		free( dec );
	}
	char tmp[200] = { 0 };
	sprintf( tmp , "500 encrypt/decrypt cycles failed at iteration %d" , i );
	TEST_ASSERT( !fail , tmp );
	return result;
}

/*-------------------------------------------------------------------------------------	33. Stress: mixed types in sequence	*/
TestCaseResult test_stress_mixed_types( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "stress_mixed_types";

	uint32_t types[] = { FENECS ,  FENECS_LIGHT };
	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , g_seed );

	int fail = 0;
	for( int i = 0 ; i < 30 && !fail ; i++ )
	{
		uint32_t type = types[i % 2];
		size_t len = 64 + i * 16;

		uint8_t *msg = malloc( len );
		if( msg == NULL )
		{
			fail = 1; break;
		}
		generate_test_data( msg , len , PATTERN_SEQUENCE );

		if( _do_roundtrip( type , g_seed , msg , len ) != 0 )
			fail = 1;

		free( msg );
	}

	TEST_ASSERT( !fail , "mixed types sequence failed" );
	return result;
}

/*-------------------------------------------------------------------------------------	34. Stress: 16MB round-trip	*/
TestCaseResult test_stress_16MB( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "stress_16MB";

	const size_t len = 16 * 1024 * 1024;
	uint8_t *msg = malloc( len );
	TEST_ASSERT_NOT_NULL( msg , "malloc 16MB failed" );
	generate_test_data( msg , len , PATTERN_RANDOM );

	int rc = _do_roundtrip( FENECS , g_seed , msg , len );
	free( msg );

	TEST_ASSERT( rc == 0 , "16MB round-trip failed" );
	return result;
}

/*-------------------------------------------------------------------------------------	35. Stress: serialize/deserialize 100x	*/
TestCaseResult test_stress_serial_100x( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "stress_serial_100x";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , g_seed );

	uint8_t msg[512];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );
	RC_HANDLE rc = fenecs_read( h , pwd , msg , sizeof( msg ) );
	TEST_ASSERT_RC_SUCCESS( rc , "encrypt failed" );

	int fail = 0;
	int i = 0;
	for( i = 0 ; i < 100 && !fail ; i++ )
	{
		void *ser = NULL;
		size_t len = 0;
		rc = fenecs_serialize_buffer( h , &ser , &len );
		if( RC_FAILURE( rc ) || ser == NULL )
		{
			fail = 1; break;
		}

		HFENECS h2 = fenecs_open( ser );
		free( ser );
		if( h2 == NULL )
		{
			fail = 1; break;
		}

		void *dec = NULL;
		size_t dec_len = 0;
		rc = fenecs_write( h2 , pwd , &dec , &dec_len );
		fenecs_close( &h2 );

		if( RC_FAILURE( rc ) )
		{
			fail = 1; break;
		}

/*	Re-encrypt for next iteration */
		if( dec != NULL ) free( dec );

		void **h2_1 = (void **)&h2;
		*h2_1 = (void *)fenecs_create( FENECS );
		if( h2 == NULL )
		{
			fail = 1; break;
		}
		rc = fenecs_read( h2 , pwd , msg , sizeof( msg ) );
		fenecs_close( &h );
		void **h_1 = (void **)&h;
		*h_1 = (void *)h2;
		if( RC_FAILURE( rc ) )
		{
			fail = 1; break;
		}
	}

	fenecs_close( &h );
	TEST_ASSERT( !fail , "100x serialize/deserialize failed" );
	return result;
}
