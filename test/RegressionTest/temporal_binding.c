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

TestCaseResult test_temporal_binding( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "temporal rounding test";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	uint8_t msg[256];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );
	
	uint32_t rounding = 5;
	RC_HANDLE rc = fenecs_ioctl( h , FNC_IOCTL_SET_ROUNDING , &rounding , sizeof( rounding ) );
	TEST_ASSERT_RC_SUCCESS( rc , "FNC_IOCTL_SET_ROUNDING failed" );
	uint32_t r = 0;
	rc = fenecs_ioctl( h , FNC_IOCTL_GET_ROUNDING , &r , sizeof( r ) );
	TEST_ASSERT_RC_SUCCESS( rc , "FNC_IOCTL_GET_ROUNDING failed" );
	TEST_ASSERT( r == rounding , "rounding set to 5 sec not set for FENECS" );

	PlatformTimer tm = { 0 };
	platform_timer_init( &tm );
	rc = fenecs_read( h , pwd , msg , sizeof( msg ) );
	TEST_ASSERT_RC_SUCCESS( rc , "encrypt failed" );
	const double tout1 = platform_timer_elapsed_ms( &tm );

	void *ser = NULL;
	size_t len = 0;
	rc = fenecs_serialize_buffer( h , &ser , &len );
	TEST_ASSERT_RC_SUCCESS( rc , "fenecs_serialize_buffer failed" );
	TEST_ASSERT_NOT_NULL( ser , "serialized is NULL" );

	fenecs_close( &h );
	const double tout2 = platform_timer_elapsed_ms( &tm );

	/*	Reopen */
	{
		HFENECS h2 = fenecs_open( ser );
		TEST_ASSERT_NOT_NULL( h2 , "fenecs_open failed" );
		void *dec = NULL;
		size_t dec_len = 0;
		rc = fenecs_write( h2 , pwd , &dec , &dec_len );
		TEST_ASSERT_RC_SUCCESS( rc , "decrypt after serialize failed" );
		TEST_ASSERT( dec_len == sizeof( msg ) , "length mismatch after serialize" );
		TEST_ASSERT( memcmp( dec , msg , sizeof( msg ) ) == 0 , "data mismatch after serialize" );

		free( dec );
		fenecs_close( &h2 );
	}
	while( platform_timer_elapsed_ms( &tm ) <= 5000 )
		platform_sleep_ms( 100 );

	/*	Reopen */
	{
		HFENECS h2 = fenecs_open( ser );
		TEST_ASSERT_NOT_NULL( h2 , "fenecs_open failed" );
		void *dec = NULL;
		size_t dec_len = 0;
		const double to = platform_timer_elapsed_ms( &tm );
		rc = fenecs_write( h2 , pwd , &dec , &dec_len );
		char tmp[100] = { 0 };
		sprintf( tmp , "decrypt must fail after expiry but succeeded after %.3f secs" , to / 1000 );
		TEST_ASSERT_RC_FAIL( rc , tmp );

		free( dec );
		fenecs_close( &h2 );
	}

	free( ser );

	return result;
}
