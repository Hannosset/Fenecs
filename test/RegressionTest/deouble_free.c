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

/*-------------------------------------------------------------------------------------	19. Repeated alloc/free (no leaks)	*/
TestCaseResult test_repeated_alloc_free( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "repeated_alloc_free";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	uint8_t msg[64];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

	for( int i = 0 ; i < 100 ; i++ )
	{
		HFENECS h = fenecs_create( FENECS );
		TEST_ASSERT_NOT_NULL( h , "fenecs_create failed in loop" );

		RC_HANDLE rc = fenecs_read( h , pwd , msg , sizeof( msg ) );
		if( RC_FAILURE( rc ) )
		{
			fenecs_close( &h );
			TEST_ASSERT( 0 , "fenecs_read failed in loop" );
		}

		fenecs_close( &h );
	}

	return result;
}
TestCaseResult test_double_close( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "double_close";

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );

	fenecs_close( &h );

	/*	Second close on the same (already cleared) handle must be harmless
		and leave the handle NULL. If the library documents a different
		contract, assert that instead. */
	fenecs_close( &h );

	TEST_ASSERT( h == NULL , "handle not cleared after close" );

	return result;
}
