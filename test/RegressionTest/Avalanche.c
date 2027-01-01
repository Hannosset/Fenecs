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
/*-------------------------------------------------------------------------------------	5. Avalanche: 1-bit change → different ciphertext	*/
TestCaseResult test_avalanche( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "avalanche";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	uint8_t msg[256];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

	uint8_t msg2[256];
	memcpy( msg2 , msg , sizeof( msg ) );
	msg2[0] ^= 1;   /* flip one bit */

	HFENECS h1 = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h1 , "create h1 failed" );
	RC_HANDLE rc = fenecs_read( h1 , pwd , msg , sizeof( msg ) );
	TEST_ASSERT_RC_SUCCESS( rc , "read h1 failed" );

	HFENECS h2 = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h2 , "create h2 failed" );
	rc = fenecs_read( h2 , pwd , msg2 , sizeof( msg2 ) );
	TEST_ASSERT_RC_SUCCESS( rc , "read h2 failed" );

	uint64_t hash1[8] = { 0 } , hash2[8] = { 0 };
	rc = fenecs_ioctl( h1 , FNC_IOCTL_GET_MAC , hash1 , sizeof( hash1 ) );
	TEST_ASSERT_RC_SUCCESS( rc , "GET_MAC h1 failed" );
	rc = fenecs_ioctl( h2 , FNC_IOCTL_GET_MAC , hash2 , sizeof( hash2 ) );
	TEST_ASSERT_RC_SUCCESS( rc , "GET_MAC h2 failed" );

	fenecs_close( &h1 );
	fenecs_close( &h2 );

	TEST_ASSERT( memcmp( hash1 , hash2 , sizeof( hash1 ) ) != 0 , "ciphertext identical for 1-bit diff" );

	return result;
}
