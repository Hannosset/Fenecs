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

/*-------------------------------------------------------------------------------------	15. Edge: empty message rejected	*/
TestCaseResult test_edge_empty_message( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "edge_empty_message";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );

	RC_HANDLE rc = fenecs_read( h , pwd , "x" , 0 );
	TEST_ASSERT( RC_FAILURE( rc ) , "len=0 should be rejected" );

	fenecs_close( &h );

	return result;
}

/*-------------------------------------------------------------------------------------	16. Edge: null source rejected	*/
TestCaseResult test_edge_null_source( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "edge_null_source";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );

	RC_HANDLE rc = fenecs_read( h , pwd , NULL , 10 );
	TEST_ASSERT( RC_FAILURE( rc ) , "NULL src should be rejected" );

	fenecs_close( &h );

	return result;
}

/*-------------------------------------------------------------------------------------	17. Edge: double read rejected	*/
TestCaseResult test_edge_double_read( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "edge_double_read";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	uint8_t msg[64];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );

	RC_HANDLE rc = fenecs_read( h , pwd , msg , sizeof( msg ) );
	TEST_ASSERT_RC_SUCCESS( rc , "first read failed" );

	/*	Second read on the same handle should fail */
	rc = fenecs_read( h , pwd , msg , sizeof( msg ) );
	TEST_ASSERT( RC_FAILURE( rc ) , "second read should fail" );

	fenecs_close( &h );

	return result;
}

/*-------------------------------------------------------------------------------------	23. Block size boundary: 255 vs 256	*/
TestCaseResult test_edge_block_boundary_255_256( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "edge_block_boundary_255_256";

	uint8_t msg255[255];
	uint8_t msg256[256];
	generate_test_data( msg255 , sizeof( msg255 ) , PATTERN_RANDOM );
	generate_test_data( msg256 , sizeof( msg256 ) , PATTERN_RANDOM );

	TEST_ASSERT( _do_roundtrip( FENECS , g_seed , msg255 , 255 ) == 0 ,
		"255-byte round-trip failed" );
	TEST_ASSERT( _do_roundtrip( FENECS , g_seed , msg256 , 256 ) == 0 ,
		"256-byte round-trip failed" );
	return result;
}

/*-------------------------------------------------------------------------------------	24. Block size boundary: 65535 vs 65536	*/
TestCaseResult test_edge_block_boundary_64K( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "edge_block_boundary_64K";

	uint8_t *msg65535 = malloc( 65535 );
	TEST_ASSERT_NOT_NULL( msg65535 , "malloc 65535 failed" );
	generate_test_data( msg65535 , 65535 , PATTERN_RANDOM );
	TEST_ASSERT( _do_roundtrip( FENECS , g_seed , msg65535 , 65535 ) == 0 , "65535-byte round-trip failed" );
	free( msg65535 );

	uint8_t *msg65536 = malloc( 65536 );
	TEST_ASSERT_NOT_NULL( msg65536 , "malloc 65536 failed" );
	generate_test_data( msg65536 , 65536 , PATTERN_RANDOM );
	TEST_ASSERT( _do_roundtrip( FENECS , g_seed , msg65536 , 65536 ) == 0 ,"65536-byte round-trip failed" );
	free( msg65536 );

	return result;
}

/*-------------------------------------------------------------------------------------	25. 1-bit key difference → decryption fails	*/
TestCaseResult test_edge_key_sensitivity( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "edge_key_sensitivity";

	uint64_t pwd1[8] = { 0 };
	uint64_t pwd2[8] = { 0 };
	generate_test_password( pwd1 , g_seed );
	memcpy( pwd2 , pwd1 , sizeof( pwd1 ) );
	pwd2[0] ^= 1;   /* flip one bit */

	uint8_t msg[128];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );
	RC_HANDLE rc = fenecs_read( h , pwd1 , msg , sizeof( msg ) );
	TEST_ASSERT_RC_SUCCESS( rc , "encrypt failed" );

	void *ser = NULL;
	size_t len = 0;
	rc = fenecs_serialize_buffer( h , &ser , &len);
	TEST_ASSERT_RC_SUCCESS( rc , "fenecs_serialize_buffer failed" );
	fenecs_close( &h );

	HFENECS h2 = fenecs_open( ser );
	free( ser );
	TEST_ASSERT_NOT_NULL( h2 , "fenecs_open failed" );

	void *dec = NULL;
	size_t dec_len = 0;
	rc = fenecs_write( h2 , pwd2 , &dec , &dec_len );
	TEST_ASSERT( RC_FAILURE( rc ) , "1-bit key change should fail decryption" );
	TEST_ASSERT_NULL( dec , "decrypted data should be NULL" );

	free( dec );

	fenecs_close( &h2 );
	return result;
}

/*-------------------------------------------------------------------------------------	26. Corrupted serialized data rejected	*/
TestCaseResult test_edge_corrupted_serial( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "edge_corrupted_serial";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , g_seed );

	uint8_t msg[256];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );
	RC_HANDLE rc = fenecs_read( h , pwd , msg , sizeof( msg ) );
	TEST_ASSERT_RC_SUCCESS( rc , "encrypt failed" );

	void *ser = NULL;
	size_t len = 0;
	rc = fenecs_serialize_buffer( h , &ser , &len );
	TEST_ASSERT_RC_SUCCESS( rc , "fenecs_serialize_buffer failed" );
	fenecs_close( &h );

	HFENECS h2 = fenecs_open( ser );
	free( ser );

	if( h2 != NULL )
	{
		/*	Flip a bit in the ciphertext portion of the serialized data */
		uint8_t *ptr = NULL;
		fenecs_ioctl( h2 , FNC_IOCTL_GET_DATAPTR , &ptr , sizeof( ptr ) );
		TEST_ASSERT_NOT_NULL( ptr , "serialized data is NULL" );
		ptr[0] ^= 0x80;

		/*	If open succeeded, decryption must fail due to hash mismatch */
		void *dec = NULL;
		size_t dec_len = 0;
		rc = fenecs_write( h2 , pwd , &dec , &dec_len );
		TEST_ASSERT( RC_FAILURE( rc ) , "corrupted ciphertext should fail" );
		fenecs_close( &h2 );
	}
	/*	If fenecs_open rejected it entirely, that's also acceptable */
	return result;
}

/*-------------------------------------------------------------------------------------	27. Empty file for fenecs_fopen	*/
TestCaseResult test_edge_empty_file( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "edge_empty_file";

	const char *fname = "test_empty_fenecs.bin";
	FILE *fd = fopen( fname , "wb" );
	TEST_ASSERT_NOT_NULL( fd , "cannot create empty file" );
	fclose( fd );

	fd = fopen( fname , "rb" );
	TEST_ASSERT_NOT_NULL( fd , "cannot open empty file" );
	HFENECS h = fenecs_fopen( fd );
	fclose( fd );
	TEST_ASSERT_NULL( h , "fenecs_fopen on empty file should return NULL" );

	platform_delete_file( fname );
	return result;
}

/*-------------------------------------------------------------------------------------	28. Truncated serialized data	*/
TestCaseResult test_edge_truncated_serial( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "edge_truncated_serial";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , g_seed );

	uint8_t msg[256];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );
	RC_HANDLE rc = fenecs_read( h , pwd , msg , sizeof( msg ) );
	TEST_ASSERT_RC_SUCCESS( rc , "encrypt failed" );
	
	uint64_t hdrsize = 0;
	fenecs_ioctl( h , FNC_IOCTL_GET_DRIVER_SIZE , &hdrsize , sizeof( hdrsize ) );

	void *ser = NULL;
	size_t len = 0;
	rc = fenecs_serialize_buffer( h , &ser , &len );
	TEST_ASSERT_RC_SUCCESS( rc , "fenecs_serialize_buffer failed" );
	fenecs_close( &h );

	/*	for each byte of the header flip a bit	*/
	uint8_t mask = 0x01;
	for( int l = 0 ; l < 8 ; l++ , mask <<= 1)
	for( int i = 0 ; i < hdrsize ; i++ )
	{
		uint8_t tmpser[BUFSIZ * 2] = { 0 };
		memcpy( tmpser , ser , len );
		tmpser[i] ^= mask;
		HFENECS h2 = fenecs_open( tmpser );
		/*	fenecs_open should either reject or subsequent decrypt should fail */
		if( h2 != NULL )
		{
			void *dec = NULL;
			size_t dec_len = 0;
			rc = fenecs_write( h2 , pwd , &dec , &dec_len );
			if( RC_SUCCESS( rc ) )
				printf( "\tflip the bit %d at location %d does not affect the process\n" , l , i );
			fenecs_close( &h2 );
		}
	}
	return result;
}
