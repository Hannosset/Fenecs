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

/*
 *	Encrypt a message, serialize to memory, reopen, decrypt and compare.
 *	Returns 0 on success, -1 on failure.
 *	Caller is responsible for freeing *cipher_out if non-NULL.
 */
int _roundtrip( const uint32_t type , const char *pwd_seed , const uint8_t *src , const size_t len , HFENECS *cipher_out )
{
	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , pwd_seed );

	/*	Encrypt */
	HFENECS h = fenecs_create( type );
	if( h == NULL )
		return -1;

	RC_HANDLE rc = fenecs_read( h , pwd , src , len );
	if( RC_FAILURE( rc ) )
	{
		printf( "\tunable to read\n" );
		fenecs_close( &h );
		return -1;
	}

	if( cipher_out != NULL )
	{
		*(void **)cipher_out = (void *)h;
		return 0;
	}

	/*	Serialize to memory */
	void *serialized = NULL;
	size_t buflen = 0;
	rc = fenecs_serialize_buffer( h , &serialized , &buflen );
	if( RC_FAILURE( rc ) || serialized == NULL )
	{
		printf( "\tunable to serialize buflen = %zu\n" , buflen );
		fenecs_close( &h );
		return -1;
	}

	/*	Free the encrypted handle — the serialized copy is independent */
	fenecs_close( &h );

	/*	Reopen from memory */
	HFENECS h2 = fenecs_open( serialized );

	/*	Free serialized buffer: inner _data first, then the struct */
	free( serialized );

	if( h2 == NULL )
		return -1;

	/*	Decrypt */
	void *decrypted = NULL;
	size_t dec_len = 0;
	rc = fenecs_write( h2 , pwd , &decrypted , &dec_len );

	fenecs_close( &h2 );

	if( RC_FAILURE( rc ) || decrypted == NULL )
	{
		printf( "\tunable to write serialized data, dec_len = %zu\n" , dec_len );
		return -1;
	}
	int match = (dec_len == len) && (memcmp( decrypted , src , len ) == 0);
	free( decrypted );

	return match ? 0 : -1;
}
/*
 *	Full round-trip with serialization, returns 0 on success.
 */
int _do_roundtrip( uint32_t type , const char *seed ,const uint8_t *src , size_t len )
{
	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , seed );

	HFENECS h = fenecs_create( type );
	if( h == NULL ) return -1;

	RC_HANDLE rc = fenecs_read( h , pwd , src , len );
	if( RC_FAILURE( rc ) )
	{
		fenecs_close( &h ); return -1;
	}

	void *ser = NULL;
	size_t dec_len = 0;
	rc = fenecs_serialize_buffer( h , &ser , &dec_len );
	fenecs_close( &h );
	if( RC_FAILURE( rc ) || ser == NULL ) return -1;

	HFENECS h2 = fenecs_open( ser );
	free( ser );
	if( h2 == NULL ) return -1;

	void *dec = NULL;
	rc = fenecs_write( h2 , pwd , &dec , &dec_len );
	fenecs_close( &h2 );

	if( RC_FAILURE( rc ) || dec == NULL ) return -1;

	int ok = (dec_len == len) && (memcmp( dec , src , len ) == 0);
	free( dec );
	return ok ? 0 : -1;
}

/*
 *	Simple encrypt-only helper, returns handle or NULL.
 */
HFENECS _do_encrypt( uint32_t type , const char *seed ,const uint8_t *src , size_t len )
{
	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , seed );

	HFENECS h = fenecs_create( type );
	if( h == NULL ) return NULL;

	RC_HANDLE rc = fenecs_read( h , pwd , src , len );
	if( RC_FAILURE( rc ) )
	{
		fenecs_close( &h ); return NULL;
	}
	return h;
}
