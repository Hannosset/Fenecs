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

/*-------------------------------------------------------------------------------------	18. Double decrypt fails	*/
TestCaseResult test_double_decrypt( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "double_decrypt";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	uint8_t msg[128];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );

	RC_HANDLE rc = fenecs_read( h , pwd , msg , sizeof( msg ) );
	TEST_ASSERT_RC_SUCCESS( rc , "encrypt failed" );

	void *dec1 = NULL;
	size_t dec1_len = 0;
	rc = fenecs_write( h , pwd , &dec1 , &dec1_len );
	TEST_ASSERT_RC_SUCCESS( rc , "first decrypt failed" );
	TEST_ASSERT( dec1_len == sizeof( msg ) , "first decrypt length mismatch" );
	TEST_ASSERT( memcmp( dec1 , msg , sizeof( msg ) ) == 0 , "first decrypt data mismatch" );
	free( dec1 );

	/*	Second decrypt on the same handle should fail (data is cleared) */
	void *dec2 = NULL;
	size_t dec2_len = 0;
	rc = fenecs_write( h , pwd , &dec2 , &dec2_len );
	TEST_ASSERT( RC_FAILURE( rc ) , "second decrypt should fail" );

	fenecs_close( &h );

	return result;
}
