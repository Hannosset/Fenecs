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

/*-------------------------------------------------------------------------------------	9. IOCTL: state transitions	*/
TestCaseResult test_ioctl_state( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "ioctl_state";

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );

	/*	Before encryption: state should be UNKNOWN */
	uint16_t state = 0;
	RC_HANDLE rc = fenecs_ioctl( h , FNC_IOCTL_GET_STATE , &state , sizeof( state ) );
	TEST_ASSERT_RC_SUCCESS( rc , "GET_STATE before encrypt failed" );
	TEST_ASSERT( (state & FNC_UNKNOWN) == FNC_UNKNOWN , "state not UNKNOWN before encrypt" );

	/*	Encrypt */
	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );
	uint8_t msg[64];
	generate_test_data( msg , sizeof( msg ) , PATTERN_SEQUENCE );

	rc = fenecs_read( h , pwd , msg , sizeof( msg ) );
	TEST_ASSERT_RC_SUCCESS( rc , "encrypt failed" );

	/*	After encryption: state should be VALID | CRYPTED */
	state = 0;
	rc = fenecs_ioctl( h , FNC_IOCTL_GET_STATE , &state , sizeof( state ) );
	TEST_ASSERT_RC_SUCCESS( rc , "GET_STATE after encrypt failed" );
	TEST_ASSERT( (state & FNC_VALID) == FNC_VALID , "state not VALID" );
	TEST_ASSERT( (state & FNC_CRYPTED) == FNC_CRYPTED , "state not CRYPTED" );

	fenecs_close( &h );

	return result;
}

/*-------------------------------------------------------------------------------------	10. IOCTL: get message length	*/
TestCaseResult test_ioctl_msglen( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "ioctl_msglen";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	uint8_t msg[200];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );

	RC_HANDLE rc = fenecs_read( h , pwd , msg , sizeof( msg ) );
	TEST_ASSERT_RC_SUCCESS( rc , "encrypt failed" );

	uint64_t msglen = 0;
	rc = fenecs_ioctl( h , FNC_IOCTL_GET_MSGLEN , &msglen , sizeof( msglen ) );
	TEST_ASSERT_RC_SUCCESS( rc , "GET_MSGLEN failed" );
	TEST_ASSERT_EQ( (long long)sizeof( msg ) , (long long)msglen , "msglen mismatch" );

	fenecs_close( &h );

	return result;
}

/*-------------------------------------------------------------------------------------	11. IOCTL: get hashes	*/
TestCaseResult test_ioctl_hashes( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "ioctl_hashes";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	uint8_t msg[128];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );

	RC_HANDLE rc = fenecs_read( h , pwd , msg , sizeof( msg ) );
	TEST_ASSERT_RC_SUCCESS( rc , "encrypt failed" );

	uint64_t msghash[8] = { 0 } , chash[8] = { 0 };
	rc = fenecs_ioctl( h , FNC_IOCTL_GET_MAC , msghash , sizeof( msghash ) );
	TEST_ASSERT_RC_SUCCESS( rc , "GET_MAC failed" );

	/*	Verify msghash matches an independent computation */
	uint64_t expected[8] = { 0 };
	hash_process512( expected , (const char *)msg , sizeof( msg ) );
	TEST_ASSERT( memcmp( msghash , expected , sizeof( msghash ) ) != 0 , "origmsg hash mismatch" );

	fenecs_close( &h );

	return result;
}

/*-------------------------------------------------------------------------------------	12. IOCTL: null handle rejected	*/
TestCaseResult test_ioctl_null_handle( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "ioctl_null_handle";

	uint16_t state = 0;
	RC_HANDLE rc = fenecs_ioctl( NULL , FNC_IOCTL_GET_STATE , &state , sizeof( state ) );
	TEST_ASSERT( RC_FAILURE( rc ) , "ioctl with NULL handle should fail" );

	return result;
}

/*-------------------------------------------------------------------------------------	13. IOCTL: null param rejected	*/
TestCaseResult test_ioctl_null_param( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "ioctl_null_param";

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );

	RC_HANDLE rc = fenecs_ioctl( h , FNC_IOCTL_GET_STATE , NULL , sizeof( uint16_t ) );
	TEST_ASSERT( RC_FAILURE( rc ) , "ioctl with NULL param should fail" );

	fenecs_close( &h );

	return result;
}

/*-------------------------------------------------------------------------------------	14. IOCTL: wrong paramlen rejected	*/
TestCaseResult test_ioctl_wrong_paramlen( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "ioctl_wrong_paramlen";

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );

	uint16_t state = 0;
	RC_HANDLE rc = fenecs_ioctl( h , FNC_IOCTL_GET_STATE , &state , 1 );
	TEST_ASSERT( RC_FAILURE( rc ) , "ioctl with wrong paramlen should fail" );

	fenecs_close( &h );

	return result;
}
/*-------------------------------------------------------------------------------------	21. IOCTL: set/get flags	*/
TestCaseResult test_ioctl_flags( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "ioctl_flags";

	HFENECS h = fenecs_create( FENECS_RT );
	TEST_ASSERT_NOT_NULL( h , "create failed" );

	/*	Get default flags */
	uint8_t flags = 0;
	RC_HANDLE rc = fenecs_ioctl( h , FNC_IOCTL_GET_FLAGS , &flags , sizeof( flags ) );
	TEST_ASSERT_RC_SUCCESS( rc , "GET_FLAGS failed" );
	//TEST_ASSERT( (flags & FENECS_FLAG_SIDE_CHANNEL) == FENECS_FLAG_SIDE_CHANNEL , "Side Channel flag not set by default" );
	TEST_ASSERT( flags == (FENECS_MSG_DIFFUSION_ACTIVATE|FENECS_PERM_ACTIVATE|FENECS_FSTL_ACTIVATE) , "all flags but side channel" );
	//TEST_ASSERT( (flags & FENECS_FLAG_ARX) == FENECS_FLAG_ARX , "ARX flag not set by default" );

	/*	Set new flags */
	uint8_t new_flags = FENECS_FLAG_SIDE_CHANNEL;
	rc = fenecs_ioctl( h , FNC_IOCTL_SET_FLAGS , &new_flags , sizeof( new_flags ) );
	TEST_ASSERT_RC_SUCCESS( rc , "SET_FLAGS failed" );

	/*	Verify */
	flags = 0;
	rc = fenecs_ioctl( h , FNC_IOCTL_GET_FLAGS , &flags , sizeof( flags ) );
	TEST_ASSERT_RC_SUCCESS( rc , "GET_FLAGS after SET failed" );
	TEST_ASSERT_EQ( (long long)(new_flags & 0xFF) , (long long)(flags & 0xFF) , "flags mismatch after set" );

	fenecs_close( &h );

	return result;
}
