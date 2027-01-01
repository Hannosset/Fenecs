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

/*-------------------------------------------------------------------------------------	1. datetime_round-trip: various sizes	*/
TestCaseResult test_roundtrip_1byte( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "roundtrip_1byte";

	uint8_t msg = 0x42;
	int rc = _roundtrip( FENECS , G_SEED_DEFAULT , &msg , 1 , NULL );
	TEST_ASSERT( rc == 0 , "1-byte round-trip failed" );

	return result;
}

TestCaseResult test_roundtrip_8bytes( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "roundtrip_8bytes";

	uint8_t msg[8];
	generate_test_data( msg , sizeof( msg ) , PATTERN_SEQUENCE );
	int rc = _roundtrip( FENECS , G_SEED_DEFAULT , msg , sizeof( msg ) , NULL );
	TEST_ASSERT( rc == 0 , "8-byte round-trip failed" );

	return result;
}

TestCaseResult test_roundtrip_64bytes( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "roundtrip_64bytes";

	uint8_t msg[64];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );
	int rc = _roundtrip( FENECS , G_SEED_DEFAULT , msg , sizeof( msg ) , NULL );
	TEST_ASSERT( rc == 0 , "64-byte round-trip failed" );

	return result;
}

TestCaseResult test_roundtrip_256bytes( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "roundtrip_256bytes";

	uint8_t msg[256];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );
	int rc = _roundtrip( FENECS , G_SEED_DEFAULT , msg , sizeof( msg ) , NULL );
	TEST_ASSERT( rc == 0 , "256-byte round-trip failed" );

	return result;
}

TestCaseResult test_roundtrip_1024bytes( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "roundtrip_1024bytes";

	uint8_t msg[1024];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );
	int rc = _roundtrip( FENECS , G_SEED_DEFAULT , msg , sizeof( msg ) , NULL );
	TEST_ASSERT( rc == 0 , "1024-byte round-trip failed" );

	return result;
}

TestCaseResult test_roundtrip_4KB( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "roundtrip_4KB";

	uint8_t msg[4096];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );
	int rc = _roundtrip( FENECS , G_SEED_DEFAULT , msg , sizeof( msg ) , NULL );
	TEST_ASSERT( rc == 0 , "4KB round-trip failed" );

	return result;
}

TestCaseResult test_roundtrip_64KB( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "roundtrip_64KB";

	uint8_t msg[65536];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );
	int rc = _roundtrip( FENECS , G_SEED_DEFAULT , msg , sizeof( msg ) , NULL );
	TEST_ASSERT( rc == 0 , "64KB round-trip failed" );

	return result;
}

TestCaseResult test_roundtrip_1MB( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "roundtrip_1MB";

	const size_t len = 1024 * 1024;
	uint8_t *msg = malloc( len );
	TEST_ASSERT_NOT_NULL( msg , "malloc 1MB failed" );

	generate_test_data( msg , len , PATTERN_RANDOM );
	int rc = _roundtrip( FENECS , G_SEED_DEFAULT , msg , len , NULL );
	free( msg );

	TEST_ASSERT( rc == 0 , "1MB round-trip failed" );

	return result;
}

/*-------------------------------------------------------------------------------------	2. datetime_round-trip: different patterns	*/
TestCaseResult test_pattern_zeros( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "pattern_zeros";

	uint8_t msg[512];
	generate_test_data( msg , sizeof( msg ) , PATTERN_ZEROS );
	int rc = _roundtrip( FENECS , G_SEED_DEFAULT , msg , sizeof( msg ) , NULL );
	TEST_ASSERT( rc == 0 , "zeros pattern round-trip failed" );

	return result;
}

TestCaseResult test_pattern_ones( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "pattern_ones";

	uint8_t msg[512];
	generate_test_data( msg , sizeof( msg ) , PATTERN_ONES );
	int rc = _roundtrip( FENECS , G_SEED_DEFAULT , msg , sizeof( msg ) , NULL );
	TEST_ASSERT( rc == 0 , "ones pattern round-trip failed" );

	return result;
}

TestCaseResult test_pattern_sequence( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "pattern_sequence";

	uint8_t msg[512];
	generate_test_data( msg , sizeof( msg ) , PATTERN_SEQUENCE );
	int rc = _roundtrip( FENECS , G_SEED_DEFAULT , msg , sizeof( msg ) , NULL );
	TEST_ASSERT( rc == 0 , "sequence pattern round-trip failed" );

	return result;
}

TestCaseResult test_pattern_alternate( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "pattern_alternate";

	uint8_t msg[512];
	generate_test_data( msg , sizeof( msg ) , PATTERN_ALTERNATE );
	int rc = _roundtrip( FENECS , G_SEED_DEFAULT , msg , sizeof( msg ) , NULL );
	TEST_ASSERT( rc == 0 , "alternate pattern round-trip failed" );

	return result;
}

TestCaseResult test_pattern_text( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "pattern_text";

	uint8_t msg[512];
	generate_test_data( msg , sizeof( msg ) , PATTERN_TEXT );
	int rc = _roundtrip( FENECS , G_SEED_DEFAULT , msg , sizeof( msg ) , NULL );
	TEST_ASSERT( rc == 0 , "text pattern round-trip failed" );

	return result;
}

/*-------------------------------------------------------------------------------------	3. datetime_round-trip: different passwords	*/
TestCaseResult test_password_alt( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "password_alt";

	uint8_t msg[256];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );
	int rc = _roundtrip( FENECS , G_SEED_ALT , msg , sizeof( msg ) , NULL );
	TEST_ASSERT( rc == 0 , "alt password round-trip failed" );

	return result;
}

TestCaseResult test_password_zero_seed( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "password_zero_seed";

	uint8_t msg[256];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );
	int rc = _roundtrip( FENECS , G_SEED_ZERO , msg , sizeof( msg ) , NULL );
	TEST_ASSERT( rc == 0 , "zero-seed password round-trip failed" );

	return result;
}
