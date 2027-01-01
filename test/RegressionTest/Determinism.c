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

/*-------------------------------------------------------------------------------------	4. Non-determinism: same input → distinct output (per-call IV)	*/
TestCaseResult test_determinism( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "determinism";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	uint8_t msg[256];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );
	HFENECS h1 = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h1 , "fenecs_create h1 failed" );
	PlatformTimer tm = { 0 };
	platform_timer_init( &tm );
	RC_HANDLE rc = fenecs_read( h1 , pwd , msg , sizeof( msg ) );
	TEST_ASSERT_RC_SUCCESS( rc , "fenecs_read h1 failed" );

	uint16_t fbb1 = 0;
	rc = fenecs_ioctl( h1 , FNC_IOCTL_GET_FEISTEL_BLK_SIZE , &fbb1 , sizeof( fbb1 ) );
	TEST_ASSERT_RC_SUCCESS( rc , "FNC_IOCTL_GET_FEISTEL_BLK_SIZE h1 failed" );

	size_t datalen1 = 0;
	rc = fenecs_ioctl( h1 , FNC_IOCTL_GET_DATALEN , &datalen1 , sizeof( datalen1 ) );
	TEST_ASSERT_RC_SUCCESS( rc , "FNC_IOCTL_GET_DATALEN h1 failed" );

	uint8_t *dataptr1 = NULL;
	rc = fenecs_ioctl( h1 , FNC_IOCTL_GET_DATAPTR , &dataptr1 , sizeof( dataptr1 ) );
	TEST_ASSERT_RC_SUCCESS( rc , "FNC_IOCTL_GET_DATAPTR h1 failed" );

	while( platform_timer_elapsed_ms( &tm ) <= 1000 )
		Sleep( 100 );

	HFENECS h2 = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h2 , "fenecs_create h2 failed" );

	rc = fenecs_read( h2 , pwd , msg , sizeof( msg ) );
	TEST_ASSERT_RC_SUCCESS( rc , "fenecs_read h2 failed" );

	uint16_t fbb2 = 0;
	rc = fenecs_ioctl( h2 , FNC_IOCTL_GET_FEISTEL_BLK_SIZE , &fbb2 , sizeof( fbb2 ) );
	TEST_ASSERT_RC_SUCCESS( rc , "FNC_IOCTL_GET_FEISTEL_BLK_SIZE h2 failed" );

	size_t datalen2 = 0;
	rc = fenecs_ioctl( h2 , FNC_IOCTL_GET_DATALEN , &datalen2 , sizeof( datalen2 ) );
	TEST_ASSERT_RC_SUCCESS( rc , "FNC_IOCTL_GET_DATALEN h2 failed" );

	uint8_t *dataptr2 = NULL;
	rc = fenecs_ioctl( h2 , FNC_IOCTL_GET_DATAPTR , &dataptr2 , sizeof( dataptr2 ) );
	TEST_ASSERT_RC_SUCCESS( rc , "FNC_IOCTL_GET_DATAPTR h2 failed" );

	TEST_ASSERT( fbb1 == fbb2 , "fbb differs for same input" );
	TEST_ASSERT( datalen1 == datalen2 , "datalen differs for same input" );

	TEST_ASSERT( memcmp( dataptr1 , dataptr2 , fbb1 * datalen1 ) != 0 , "ciphertext identical for same input after 1 sec" );

	fenecs_close( &h1 );

	fenecs_close( &h2 );

	return result;
}

