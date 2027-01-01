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

/*-------------------------------------------------------------------------------------	Wrong password: decrypt must fail	*/
TestCaseResult test_wrong_password( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "wrong_password";

	uint64_t pwd_enc[8] = { 0 } , pwd_wrong[8] = { 0 };
	generate_test_password( pwd_enc , G_SEED_DEFAULT );
	generate_test_password( pwd_wrong , G_SEED_ALT );

	uint8_t msg[256];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );

	RC_HANDLE rc = fenecs_read( h , pwd_enc , msg , sizeof( msg ) );
	TEST_ASSERT_RC_SUCCESS( rc , "encrypt failed" );

	/*	Serialize and reopen so the handle is in CRYPTED | UNKNOWN state */
	void *ser = NULL;
	size_t len = 0;
	rc = fenecs_serialize_buffer( h , &ser , &len );
	TEST_ASSERT_RC_SUCCESS( rc , "fenecs_serialize_buffer failed" );
	TEST_ASSERT_NOT_NULL( ser , "serialized buffer is NULL" );

	HFENECS h2 = fenecs_open( ser );
	free( ser );
	TEST_ASSERT_NOT_NULL( h2 , "fenecs_open failed" );

	/*	Decrypt with wrong password — must fail */
	void *dec = NULL;
	size_t dec_len = 0;
	rc = fenecs_write( h2 , pwd_wrong , &dec , &dec_len );
	TEST_ASSERT( RC_FAILURE( rc ) , "wrong password should fail" );
	TEST_ASSERT_NULL( dec , "decrypted ptr should be NULL on failure" );

	fenecs_close( &h2 );
	fenecs_close( &h );

	return result;
}
