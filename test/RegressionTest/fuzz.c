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

/*-------------------------------------------------------------------------------------	RETURN CODE CHECK MACROS	*/
/**
 *  Expect an API call returning a RC_HANDLE to fail with the expected 32 bits value code.
 *  \param	call		the API call expression returning RC_HANDLE, e.g. fenecs_ioctl( ... )
 *  \param	expected	expected 32 bits value code, e.g. INVALID_ARGUMENT + FILE_HANDLE
 *  \param	msg		message displayed when the expectation fails
 */
#define RC_EXPECT( call , expected , msg )	\
	do	\
	{	\
		RC_HANDLE rc_ = (call);	\
		TEST_ASSERT( RC_FAILURE( rc_ ) && rccode( rc_ ) == ( expected ) , msg );	\
	} while( 0 )
/**
 *  Expect the last FENECS return code recorded on the current thread to carry the expected
 *  32 bits value code - used for the API calls returning a handle (or NULL) instead of a RC_HANDLE.
 *  \param	expected	expected 32 bits value code, e.g. INVALID_SOURCE_ERR
 *  \param	msg		message displayed when the expectation fails
 */
#define RC_EXPECT_LAST( expected , msg )	\
	do	\
	{	\
		RC_HANDLE rc_ = get_fenecs_last_return_code();	\
		TEST_ASSERT( RC_FAILURE( rc_ ) && rccode( rc_ ) == ( expected ) , msg );	\
	} while( 0 )


/*-------------------------------------------------------------------------------------	36. Fuzz: invalid IOCTL command	*/
TestCaseResult test_fuzz_invalid_ioctl( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "fuzz_invalid_ioctl";

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );

	uint32_t dummy = 0;
	RC_HANDLE rc = fenecs_ioctl( h , 0xDEAD0000 , &dummy , sizeof( dummy ) );
	TEST_ASSERT( RC_FAILURE( rc ) , "invalid IOCTL should fail" );

	fenecs_close( &h );
	return result;
}

/*-------------------------------------------------------------------------------------	37. Fuzz: test ioctl and return code	*/
TestCaseResult test_ioctl_and_return_codes( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "test_ioctl_and_return_codes";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , g_seed );

	uint8_t msg[128];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

	/*-----------------------------------------------------------------	constructors: wrong arguments	*/
	/*	invalid driver type	*/
	HFENECS hbad = fenecs_create( 0 );
	TEST_ASSERT_NULL( hbad , "fenecs_create( 0 ) must fail" );
	RC_EXPECT_LAST( INVALID_ARGUMENT , "fenecs_create( 0 ) must report INVALID_ARGUMENT" );

	/*	NULL source	*/
	TEST_ASSERT_NULL( fenecs_open( NULL ) , "fenecs_open( NULL ) must fail" );
	RC_EXPECT_LAST( INVALID_SOURCE_ERR , "fenecs_open( NULL ) must report INVALID_SOURCE_ERR" );

	/*	NULL file handle	*/
	TEST_ASSERT_NULL( fenecs_fopen( NULL ) , "fenecs_fopen( NULL ) must fail" );
	RC_EXPECT_LAST( INVALID_ARGUMENT + FILE_HANDLE , "fenecs_fopen( NULL ) must report INVALID_ARGUMENT + FILE_HANDLE" );

	/*	empty file: the header cannot be read	*/
	FILE *fd = tmpfile();
	TEST_ASSERT_NOT_NULL( fd , "tmpfile failed" );
	TEST_ASSERT_NULL( fenecs_fopen( fd ) , "fenecs_fopen on an empty file must fail" );
	RC_EXPECT_LAST( INVALID_SOURCE_ERR , "fenecs_fopen on an empty file must report INVALID_SOURCE_ERR" );
	fclose( fd );

	/*	zero-filled header: the type field matches no known cipher	*/
	fd = tmpfile();
	{
		char zeros[4096] = { 0 };
		fwrite( zeros , 1 , sizeof( zeros ) , fd );
		rewind( fd );
	}
	TEST_ASSERT_NULL( fenecs_fopen( fd ) , "fenecs_fopen on a zero-filled header must fail" );
	RC_EXPECT_LAST( INVALID_DATA_FORMAT + FENECS_TYPE , "fenecs_fopen on a zero-filled header must report INVALID_DATA_FORMAT + FENECS_TYPE" );
	fclose( fd );

	/*	close is a no-op on a NULL handle - must not crash	*/
	fenecs_close( NULL );

	/*-----------------------------------------------------------------	NULL handle on every API	*/
	/*	GET_LAST_ERRCODE is the one ioctl that works on a NULL handle	*/
	uint64_t last = 0;
	RC_HANDLE rc = fenecs_ioctl( NULL , FNC_IOCTL_GET_LAST_ERRCODE , &last , sizeof( last ) );
	TEST_ASSERT_RC_SUCCESS( rc , "GET_LAST_ERRCODE must succeed even on a NULL handle" );
	TEST_ASSERT( last == get_fenecs_last_return_code() , "GET_LAST_ERRCODE must match get_fenecs_last_return_code()" );

	/*	the same ioctl with a NULL param or a wrong paramlen	*/
	RC_EXPECT( fenecs_ioctl( NULL , FNC_IOCTL_GET_LAST_ERRCODE , NULL , sizeof( last ) ) , INVALID_DATAPTR_ERR , "GET_LAST_ERRCODE with a NULL param must report INVALID_DATAPTR_ERR" );
	RC_EXPECT( fenecs_ioctl( NULL , FNC_IOCTL_GET_LAST_ERRCODE , &last , 0 ) , INVALID_DATAPTR_ERR , "GET_LAST_ERRCODE with paramlen 0 must report INVALID_DATAPTR_ERR" );

	uint16_t state = 0;
	RC_EXPECT( fenecs_ioctl( NULL , FNC_IOCTL_GET_STATE , &state , sizeof( state ) ) , INVALID_HANDLE_ERR , "ioctl with a NULL handle must report INVALID_HANDLE_ERR" );

	void *dec = NULL;
	size_t dec_len = 0;
	RC_EXPECT( fenecs_read( NULL , pwd , msg , sizeof( msg ) ) , INVALID_HANDLE_ERR , "read with a NULL handle must report INVALID_HANDLE_ERR" );
	RC_EXPECT( fenecs_write( NULL , pwd , &dec , &dec_len ) , INVALID_HANDLE_ERR , "write with a NULL handle must report INVALID_HANDLE_ERR" );

	void *ser = NULL;
	size_t serlen = 0;
	RC_EXPECT( fenecs_serialize_buffer( NULL , &ser , &serlen ) , INVALID_HANDLE_ERR , "serialize_buffer with a NULL handle must report INVALID_HANDLE_ERR" );

	fd = tmpfile();
	TEST_ASSERT_NOT_NULL( fd , "tmpfile failed" );
	RC_EXPECT( fenecs_serialize_file( NULL , fd ) , INVALID_HANDLE_ERR , "serialize_file with a NULL handle must report INVALID_HANDLE_ERR" );
	fclose( fd );

	/*-----------------------------------------------------------------	live handle: argument validation	*/
	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );

	/*	ioctl: NULL param, paramlen 0, unknown command	*/
	uint32_t dummy = 0;
	RC_EXPECT( fenecs_ioctl( h , FNC_IOCTL_GET_STATE , NULL , sizeof( state ) ) , INVALID_DATAPTR_ERR , "ioctl with a NULL param must report INVALID_DATAPTR_ERR" );
	RC_EXPECT( fenecs_ioctl( h , FNC_IOCTL_GET_STATE , &state , 0 ) , INVALID_LENGTH_ERR , "ioctl with paramlen 0 must report INVALID_LENGTH_ERR" );
	RC_EXPECT( fenecs_ioctl( h , 0xDEAD0000 , &dummy , sizeof( dummy ) ) , INVALID_ARGUMENT , "unknown ioctl command must report INVALID_ARGUMENT" );

	/*	read: NULL src, NULL pwd, zero length	*/
	RC_EXPECT( fenecs_read( h , pwd , NULL , sizeof( msg ) ) , INVALID_BUFFERPTR_ERR , "read with a NULL source must report INVALID_BUFFERPTR_ERR" );
	RC_EXPECT( fenecs_read( h , NULL , msg , sizeof( msg ) ) , INVALID_ARGUMENT , "read with a NULL password must report INVALID_ARGUMENT" );
	RC_EXPECT( fenecs_read( h , pwd , msg , 0 ) , INVALID_LENGTH_ERR , "read with a zero length must report INVALID_LENGTH_ERR" );

	/*	write: NULL dest, NULL pwd, zero message length (fresh driver)	*/
	RC_EXPECT( fenecs_write( h , pwd , NULL , &dec_len ) , INVALID_BUFFERPTR_ERR , "write with a NULL dest must report INVALID_BUFFERPTR_ERR" );
	RC_EXPECT( fenecs_write( h , NULL , &dec , &dec_len ) , INVALID_ARGUMENT , "write with a NULL password must report INVALID_ARGUMENT" );
	RC_EXPECT( fenecs_write( h , pwd , &dec , &dec_len ) , INVALID_LENGTH_ERR , "write on a fresh driver (msg_len 0) must report INVALID_LENGTH_ERR" );

	/*	serialize_buffer: NULL dest, NULL destlen, unencrypted driver	*/
	RC_EXPECT( fenecs_serialize_buffer( h , NULL , &serlen ) , INVALID_BUFFERPTR_ERR , "serialize_buffer with a NULL dest must report INVALID_BUFFERPTR_ERR" );
	RC_EXPECT( fenecs_serialize_buffer( h , &ser , NULL ) , INVALID_DATAPTR_ERR , "serialize_buffer with a NULL destlen must report INVALID_DATAPTR_ERR" );
	RC_EXPECT( fenecs_serialize_buffer( h , &ser , &serlen ) , NOTHING_TO_DO , "serialize_buffer on an unencrypted driver must report NOTHING_TO_DO" );
	TEST_ASSERT_NULL( ser , "dest must stay NULL after a failed serialization" );
	TEST_ASSERT( serlen == 0 , "destlen must be 0 after a failed serialization" );

	/*	serialize_file: NULL fd, driver not FNC_VALID yet	*/
	fd = tmpfile();
		TEST_ASSERT_NOT_NULL( fd , "tmpfile failed" );
	RC_EXPECT( fenecs_serialize_file( h , NULL ) , INVALID_ARGUMENT + FILE_HANDLE , "serialize_file with a NULL fd must report INVALID_ARGUMENT + FILE_HANDLE" );
	RC_EXPECT( fenecs_serialize_file( h , fd ) , INVALID_DATA_FORMAT + FENECS_TYPE , "serialize_file on a non-VALID driver must report INVALID_DATA_FORMAT + FENECS_TYPE" );
		fclose( fd );

	/*-----------------------------------------------------------------	wrong parameter types: one probe per GET/SET ioctl	*/
	/*	a 7-byte buffer is the wrong size for every ioctl parameter - the size check rejects	*/
	/*	before any write, so the buffer is never touched	*/
	uint8_t probe[7] = { 0 };
	RC_EXPECT( fenecs_ioctl( h , FNC_IOCTL_GET_STATE			, probe , sizeof( probe ) ) , INVALID_DATAPTR_ERR , "GET_STATE with a wrong paramlen must report INVALID_DATAPTR_ERR" );
	RC_EXPECT( fenecs_ioctl( h , FNC_IOCTL_GET_MSGLEN		, probe , sizeof( probe ) ) , INVALID_DATAPTR_ERR , "GET_MSGLEN with a wrong paramlen must report INVALID_DATAPTR_ERR" );
	RC_EXPECT( fenecs_ioctl( h , FNC_IOCTL_GET_DATALEN		, probe , sizeof( probe ) ) , INVALID_DATAPTR_ERR , "GET_DATALEN with a wrong paramlen must report INVALID_DATAPTR_ERR" );
	RC_EXPECT( fenecs_ioctl( h , FNC_IOCTL_GET_DRIVER_SIZE	, probe , sizeof( probe ) ) , INVALID_DATAPTR_ERR , "GET_DRIVER_SIZE with a wrong paramlen must report INVALID_DATAPTR_ERR" );
	RC_EXPECT( fenecs_ioctl( h , FNC_IOCTL_GET_DATAPTR		, probe , sizeof( probe ) ) , INVALID_DATAPTR_ERR , "GET_DATAPTR with a wrong paramlen must report INVALID_DATAPTR_ERR" );
	RC_EXPECT( fenecs_ioctl( h , FNC_IOCTL_GET_MAC			, probe , sizeof( probe ) ) , INVALID_DATAPTR_ERR , "GET_MAC with a wrong paramlen must report INVALID_DATAPTR_ERR" );
	RC_EXPECT( fenecs_ioctl( h , FNC_IOCTL_GET_FLAGS			, probe , sizeof( probe ) ) , INVALID_DATAPTR_ERR , "GET_FLAGS with a wrong paramlen must report INVALID_DATAPTR_ERR" );
	RC_EXPECT( fenecs_ioctl( h , FNC_IOCTL_GET_ROUNDING		, probe , sizeof( probe ) ) , INVALID_DATAPTR_ERR , "GET_ROUNDING with a wrong paramlen must report INVALID_DATAPTR_ERR" );
	RC_EXPECT( fenecs_ioctl( h , FNC_IOCTL_GET_FEISTEL_BLK_SIZE	, probe , sizeof( probe ) ) , INVALID_DATAPTR_ERR , "GET_FEISTEL_BLK_SIZE with a wrong paramlen must report INVALID_DATAPTR_ERR" );
	RC_EXPECT( fenecs_ioctl( h , FNC_IOCTL_GET_RD_PARAMS		, probe , sizeof( probe ) ) , INVALID_DATAPTR_ERR , "GET_RD_PARAMS with a wrong paramlen must report INVALID_DATAPTR_ERR" );
	RC_EXPECT( fenecs_ioctl( h , FNC_IOCTL_SET_FLAGS			, probe , sizeof( probe ) ) , INVALID_DATAPTR_ERR , "SET_FLAGS with a wrong paramlen must report INVALID_DATAPTR_ERR" );
	RC_EXPECT( fenecs_ioctl( h , FNC_IOCTL_SET_ROUNDING		, probe , sizeof( probe ) ) , INVALID_DATAPTR_ERR , "SET_ROUNDING with a wrong paramlen must report INVALID_DATAPTR_ERR" );
	RC_EXPECT( fenecs_ioctl( h , FNC_IOCTL_SET_PERMUTATION_NOISE	, probe , sizeof( probe ) ) , INVALID_DATAPTR_ERR , "SET_PERMUTATION_NOISE with a wrong paramlen must report INVALID_DATAPTR_ERR" );
	RC_EXPECT( fenecs_ioctl( h , FNC_IOCTL_SET_FEISTEL_NOISE		, probe , sizeof( probe ) ) , INVALID_DATAPTR_ERR , "SET_FEISTEL_NOISE with a wrong paramlen must report INVALID_DATAPTR_ERR" );

	/*-----------------------------------------------------------------	success paths in the UNKNOWN state	*/
	/*	GET_FLAGS reads the current default, SET_FLAGS writes it back unchanged	*/
	uint8_t flags = 0;
	rc = fenecs_ioctl( h , FNC_IOCTL_GET_FLAGS , &flags , sizeof( flags ) );
	TEST_ASSERT_RC_SUCCESS( rc , "GET_FLAGS must succeed on an UNKNOWN driver" );

	rc = fenecs_ioctl( h , FNC_IOCTL_SET_FLAGS , &flags , sizeof( flags ) );
	TEST_ASSERT_RC_SUCCESS( rc , "SET_FLAGS must succeed on an UNKNOWN driver" );

	uint8_t flags2 = 0;
	rc = fenecs_ioctl( h , FNC_IOCTL_GET_FLAGS , &flags2 , sizeof( flags2 ) );
	TEST_ASSERT_RC_SUCCESS( rc , "GET_FLAGS after SET_FLAGS failed" );
	TEST_ASSERT( flags2 == flags , "GET_FLAGS must return the value set by SET_FLAGS" );

	uint32_t rounding = 0;
	rc = fenecs_ioctl( h , FNC_IOCTL_SET_ROUNDING , &rounding , sizeof( rounding ) );
	TEST_ASSERT_RC_SUCCESS( rc , "SET_ROUNDING must succeed on an UNKNOWN driver" );

	/*-----------------------------------------------------------------	encrypt, then the parameters are locked	*/
	rc = fenecs_read( h , pwd , msg , sizeof( msg ) );
	TEST_ASSERT_RC_SUCCESS( rc , "encrypt failed" );

	rc = fenecs_ioctl( h , FNC_IOCTL_GET_STATE , &state , sizeof( state ) );
	TEST_ASSERT_RC_SUCCESS( rc , "GET_STATE failed" );
	TEST_ASSERT( state == ( FNC_CRYPTED | FNC_VALID ) , "state must be CRYPTED | VALID after encryption" );

	rounding = 5;
	RC_EXPECT( fenecs_ioctl( h , FNC_IOCTL_SET_ROUNDING , &rounding , sizeof( rounding ) ) , UNABLE_TO_PROCEED_ERR + FENECS_TYPE , "SET_ROUNDING on a crypted driver must report UNABLE_TO_PROCEED_ERR + FENECS_TYPE" );
	uint8_t f8 = 0;
	RC_EXPECT( fenecs_ioctl( h , FNC_IOCTL_SET_FLAGS , &f8 , sizeof( f8 ) ) , UNABLE_TO_PROCEED_ERR + FENECS_TYPE , "SET_FLAGS on a crypted driver must report UNABLE_TO_PROCEED_ERR + FENECS_TYPE" );
	RC_EXPECT( fenecs_ioctl( h , FNC_IOCTL_SET_PERMUTATION_NOISE , &f8 , sizeof( f8 ) ) , UNABLE_TO_PROCEED_ERR + FENECS_TYPE , "SET_PERMUTATION_NOISE on a crypted driver must report UNABLE_TO_PROCEED_ERR + FENECS_TYPE" );
	RC_EXPECT( fenecs_ioctl( h , FNC_IOCTL_SET_FEISTEL_NOISE , &f8 , sizeof( f8 ) ) , UNABLE_TO_PROCEED_ERR + FENECS_TYPE , "SET_FEISTEL_NOISE on a crypted driver must report UNABLE_TO_PROCEED_ERR + FENECS_TYPE" );

	RC_EXPECT( fenecs_read( h , pwd , msg , sizeof( msg ) ) , NOTHING_TO_DO , "read on an already crypted driver must report NOTHING_TO_DO" );

	/*-----------------------------------------------------------------	decrypt, then the lifecycle ends	*/
	dec = NULL;
	dec_len = 0;
	rc = fenecs_write( h , pwd , &dec , &dec_len );
	TEST_ASSERT_RC_SUCCESS( rc , "decrypt failed" );
	TEST_ASSERT_NOT_NULL( dec , "decrypted buffer must not be NULL" );
	TEST_ASSERT( dec_len == sizeof( msg ) && memcmp( dec , msg , sizeof( msg ) ) == 0 , "decrypted data must match the original" );
	free( dec );

	/*	the spent driver has msg_len 0: write must report INVALID_LENGTH_ERR	*/
	dec = NULL;
	dec_len = 0;
	RC_EXPECT( fenecs_write( h , pwd , &dec , &dec_len ) , INVALID_LENGTH_ERR , "write on a spent driver must report INVALID_LENGTH_ERR" );

	/*	SET_ROUNDING is accepted again once the driver is UNKNOWN	*/
	uint32_t r2 = 0;
	rc = fenecs_ioctl( h , FNC_IOCTL_SET_ROUNDING , &r2 , sizeof( r2 ) );
	TEST_ASSERT_RC_SUCCESS( rc , "SET_ROUNDING after decode must succeed" );

	fenecs_close( &h );
	return result;
}

/*-------------------------------------------------------------------------------------	38. Fuzz: bit-flipped ciphertext after open	*/
TestCaseResult test_fuzz_bitflip_ciphertext( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "fuzz_bitflip_ciphertext";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , g_seed );

	uint8_t msg[256];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );
	RC_HANDLE rc = fenecs_read( h , pwd , msg , sizeof( msg ) );
	TEST_ASSERT_RC_SUCCESS( rc , "encrypt failed" );

	/*	Get data pointer and flip bits */
	void *data_ptr = NULL;
	rc = fenecs_ioctl( h , FNC_IOCTL_GET_DATAPTR , &data_ptr , sizeof( data_ptr ) );
	TEST_ASSERT_RC_SUCCESS( rc , "GET_DATAPTR failed" );
	TEST_ASSERT_NOT_NULL( data_ptr , "data pointer is NULL" );

	/*	Flip 4 bits at different positions */
	((uint8_t *)data_ptr)[0] ^= 0x01;
	((uint8_t *)data_ptr)[64] ^= 0x80;
	((uint8_t *)data_ptr)[128] ^= 0x40;
	((uint8_t *)data_ptr)[255] ^= 0x02;

	/*	Decryption must fail — the hash will not match */
	void *dec = NULL;
	size_t dec_len = 0;
	rc = fenecs_write( h , pwd , &dec , &dec_len );
	TEST_ASSERT( RC_FAILURE( rc ) , "bit-flipped ciphertext should fail decryption" );
	TEST_ASSERT_NULL( dec , "decrypted data should be NULL" );

	fenecs_close( &h );
	return result;
}

/*-------------------------------------------------------------------------------------	39. Fuzz: corrupted driver metadata	*/
TestCaseResult test_fuzz_corrupted_metadata( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "fuzz_corrupted_metadata";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , g_seed );

	uint8_t msg[256];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );
	RC_HANDLE rc = fenecs_read( h , pwd , msg , sizeof( msg ) );
	TEST_ASSERT_RC_SUCCESS( rc , "encrypt failed" );

	uint8_t *ser = NULL;
	size_t len = 0;
	rc = fenecs_serialize_buffer( h , &ser , &len);
	TEST_ASSERT_RC_SUCCESS( rc , "fenecs_serialize_buffer failed" );
	fenecs_close( &h );

	/*	Corrupt _msg_len in the serialized copy */
	ser[24 + 2] = 1;	/* claim 1 byte instead of 256 */

	HFENECS h2 = fenecs_open( ser );
	free( ser );

	if( h2 != NULL )
	{
		void *dec = NULL;
		size_t dec_len = 0;
		rc = fenecs_write( h2 , pwd , &dec , &dec_len );
		TEST_ASSERT( RC_FAILURE( rc ) , "corrupted MsgLen should fail" );
		fenecs_close( &h2 );
	}
	return result;
}

/*-------------------------------------------------------------------------------------	40. Fuzz: IOCTL on closed handle	*/
TestCaseResult test_fuzz_ioctl_closed_handle( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "fuzz_ioctl_closed_handle";

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );
	fenecs_close( &h );

	/*	h is now NULL */
	uint32_t state = 0;
	RC_HANDLE rc = fenecs_ioctl( h , FNC_IOCTL_GET_STATE , &state , sizeof( state ) );
	TEST_ASSERT( RC_FAILURE( rc ) , "ioctl on NULL handle should fail" );
	return result;
}

/*-------------------------------------------------------------------------------------	41. Fuzz: fenecs_serialize_buffer on unencrypted handle	*/
TestCaseResult test_fuzz_write_unencrypted( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "fuzz_write_unencrypted";

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );

	void *ser = NULL;
	size_t len = 0;
	RC_HANDLE rc = fenecs_serialize_buffer( h , &ser , &len );
	TEST_ASSERT( RC_FAILURE( rc ) , "fenecs_serialize_buffer on unencrypted handle should fail" );
	TEST_ASSERT_NULL( ser , "serialized buffer should be NULL" );

	free( ser );
	fenecs_close( &h );
	return result;
}

/*-------------------------------------------------------------------------------------	42. Fuzz: random bit positions in ciphertext (20 trials)	*/
TestCaseResult test_fuzz_random_bitflips( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "fuzz_random_bitflips_20";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , g_seed );

	uint8_t msg[256];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

	int fail = 0;
	for( int trial = 0 ; trial < 20 && !fail ; trial++ )
	{
		HFENECS h = fenecs_create( FENECS );
		if( h == NULL )
		{
			fail = 1; break;
		}

		RC_HANDLE rc = fenecs_read( h , pwd , msg , sizeof( msg ) );
		if( RC_FAILURE( rc ) )
		{
			fenecs_close( &h ); fail = 1; break;
		}

		void *data_ptr = NULL;
		rc = fenecs_ioctl( h , FNC_IOCTL_GET_DATAPTR , &data_ptr , sizeof( data_ptr ) );
		if( RC_FAILURE( rc ) || data_ptr == NULL )
		{
			fenecs_close( &h ); fail = 1; break;
		}

		/*	Flip a random byte */
		uint32_t r = platform_random();
		size_t offset = r % (sizeof( msg ));
		uint8_t bit = 1 << ((r >> 8) % 8);
		((uint8_t *)data_ptr)[offset] ^= bit;

		void *dec = NULL;
		size_t dec_len = 0;
		rc = fenecs_write( h , pwd , &dec , &dec_len );
		/*	Must fail — any single bit flip changes the hash */
		if( RC_SUCCESS( rc ) )
		{
			free( dec );
			fenecs_close( &h );
			fail = 1;
			break;
		}
		fenecs_close( &h );
	}

	TEST_ASSERT( !fail , "random bitflip should always fail decryption" );
	return result;
}

