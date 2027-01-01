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

/*-------------------------------------------------------------------------------------	7. Serialization round-trip (memory)	*/
TestCaseResult test_serialize_memory( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "serialize_memory";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	uint8_t msg[512];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );

	RC_HANDLE rc = fenecs_read( h , pwd , msg , sizeof( msg ) );
	TEST_ASSERT_RC_SUCCESS( rc , "encrypt failed" );

	/*	Check state is VALID | CRYPTED */
	uint16_t state = 0;
	rc = fenecs_ioctl( h , FNC_IOCTL_GET_STATE , &state , sizeof( state ) );
	TEST_ASSERT_RC_SUCCESS( rc , "GET_STATE failed" );
	TEST_ASSERT( (state & FNC_VALID) == FNC_VALID , "state not VALID after encrypt" );
	TEST_ASSERT( (state & FNC_CRYPTED) == FNC_CRYPTED , "state not CRYPTED after encrypt" );

	/*	Serialize */
	void *ser = NULL;
	size_t len = 0;
	rc = fenecs_serialize_buffer( h , &ser , &len );
	TEST_ASSERT_RC_SUCCESS( rc , "fenecs_serialize_buffer failed" );
	TEST_ASSERT_NOT_NULL( ser , "serialized is NULL" );

	fenecs_close( &h );

	/*	Reopen */
	HFENECS h2 = fenecs_open( ser );
	TEST_ASSERT_NOT_NULL( h2 , "fenecs_open failed" );

	/*	Verify state is CRYPTED | UNKNOWN */
	state = 0;
	fenecs_ioctl( h2 , FNC_IOCTL_GET_STATE , &state , sizeof( state ) );
	TEST_ASSERT( (state & FNC_CRYPTED) == FNC_CRYPTED , "state not CRYPTED after open" );
	TEST_ASSERT( (state & FNC_UNKNOWN) == FNC_UNKNOWN , "state not UNKNOWN after open" );

	/*	Decrypt and compare */
	void *dec = NULL;
	size_t dec_len = 0;
	rc = fenecs_write( h2 , pwd , &dec , &dec_len );
	TEST_ASSERT_RC_SUCCESS( rc , "decrypt after serialize failed" );
	TEST_ASSERT( dec_len == sizeof( msg ) , "length mismatch after serialize" );
	TEST_ASSERT( memcmp( dec , msg , sizeof( msg ) ) == 0 , "data mismatch after serialize" );

	free( dec );
	free( ser );
	fenecs_close( &h2 );

	return result;
}
/*-------------------------------------------------------------------------------------	8. Serialization round-trip (file)	*/
TestCaseResult test_serialize_file( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "serialize_file";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	uint8_t msg[1024];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );

	RC_HANDLE rc = fenecs_read( h , pwd , msg , sizeof( msg ) );
	TEST_ASSERT_RC_SUCCESS( rc , "encrypt failed" );

	const char *fname = "test_temp_fenecs.bin";
	FILE *fd = fopen( fname , "wb" );
	TEST_ASSERT_NOT_NULL( fd , "fopen wb failed" );

	rc = fenecs_serialize_file( h , fd );
	TEST_ASSERT_RC_SUCCESS( rc , "fenecs_serialize_file failed" );
	fclose( fd );
	fenecs_close( &h );

	fd = fopen( fname , "rb" );
	TEST_ASSERT_NOT_NULL( fd , "fopen rb failed" );

	HFENECS h2 = fenecs_fopen( fd );
	fclose( fd );
	TEST_ASSERT_NOT_NULL( h2 , "fenecs_fopen failed" );

	void *dec = NULL;
	size_t dec_len = 0;
	rc = fenecs_write( h2 , pwd , &dec , &dec_len );
	TEST_ASSERT_RC_SUCCESS( rc , "decrypt after file serialize failed" );
	TEST_ASSERT( dec_len == sizeof( msg ) , "length mismatch after file serialize" );
	TEST_ASSERT( memcmp( dec , msg , sizeof( msg ) ) == 0 , "data mismatch after file serialize" );

	free( dec );
	fenecs_close( &h2 );
	platform_delete_file( fname );

	return result;
}
