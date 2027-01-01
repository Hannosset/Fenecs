/**
 *  PROJECT Shangri-La Network
 *    @file cipher.h
 *   @brief basic benchmark cipher interface
 *  @author Christophe Yves Marie Auguste Hannosset
 *    @date 2027/01/01
 * @version 1.0
 * ------------------------------------------------------
 * @section License
 * Copyright 2027 Christophe Yves Marie Auguste Hannosset
 * --------------------------------------------------------------------------------------------------------------------------------------
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at: http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and limitations under the License.
 * ---------------------------------------------------------------------------------------------------------------------------------------
 **/
#ifndef __CIPHER_H_INCLUDED__
#define __CIPHER_H_INCLUDED__

#define FULL_NIST_TEST	1
#define TRIVIUM		0x100
#define CHACHA20	0x101
#define AES_256_CTR	0x102
#define AES_128_R2	0x103
#define TRIPLE_DES	0x104
#define GOST		0x105
#define NR_FENECS_MODEL	3
//	--------------------------------------------------------------------------------- CONSTANTS
#ifdef __cplusplus
extern "C" {
#endif

	static const uint32_t cipher_types[] =
	{
		  FENECS
		, FENECS_LIGHT
		, FENECS_RT
		, TRIVIUM
		, CHACHA20
		, AES_256_CTR
		, AES_128_R2
	#if ( FULL_NIST_TEST == 2 )
		, TRIPLE_DES
		, GOST
	#endif
		, 0
	};
	static const char *cipher_names[] =
	{
		"FENECS"
		, "FENECS_LIGHT"
		, "FENECS_RT"
		, "TRIVIUM"
		, "ChaCha20"
		, "AES-256-CTR"
		, "AES-128-R2"
	#if ( FULL_NIST_TEST == 2 )
		, "3-DES"
		, "GOST-34.12-2015"
	#endif
		, NULL
	};

#	define NUM_CIPHER   (sizeof( cipher_types ) / sizeof( cipher_types[0]) - 1)


	/*-------------------------------------------------------------------------------------	GOST-34.12-2015 - KUZNYECHIK	*/
	void Kuznyechik_encrypt( const uint8_t *key , const uint8_t *iv , const uint8_t *plaintext , size_t len , uint8_t *ciphertext , size_t *cipher_len );

	/*-------------------------------------------------------------------------------------	3-DES	*/
	int des3_encrypt( const uint8_t key[24] , const uint8_t iv[8] , const uint8_t *pt , size_t ptlen , uint8_t *out , size_t *outlen );

	/*-------------------------------------------------------------------------------------	CHACHA	*/
	void chacha20_encrypt( const uint8_t *key32 , const uint8_t *nonce12 , const uint8_t *pt , uint8_t *ct , size_t len );

	/*-------------------------------------------------------------------------------------	AES-256-CRT	*/
	void aes256_ctr( const uint8_t key[32] , const uint8_t nonce[16] , const uint8_t *pt , uint8_t *ct , size_t len );

	/*-------------------------------------------------------------------------------------	AES-128-R2 (positive control)	*/
	void aes128_r2_encrypt( const uint8_t key[16] , const uint8_t *pt , size_t pt_len , uint8_t *out_buf , size_t *out_cap );
	
	/*-------------------------------------------------------------------------------------	TRIVIUM	*/
	void trivium_encrypt_keystream( const uint8_t *const in , const size_t in_len , uint8_t *const out , size_t *const out_len );
	void trivium_rand_encrypt( const uint8_t *const in , const size_t in_len , uint8_t *const out , size_t *const out_len );

	/*-------------------------------------------------------------------------------------	FENRECS	*/
	bool fenecs_encrypt( const size_t ftype , const uint64_t pwd[8] , const uint8_t *const pt , const size_t pt_len , uint8_t *const out_buf , size_t *const out_cap );
	size_t fenecs_encrypt_serialize( const size_t ftype , const uint64_t pwd[8] , const uint8_t *const pt , const size_t pt_len , uint8_t *const out_buf , size_t *const out_cap );
	bool fenecs_deserialize_decrypt( const uint8_t *const pt , const uint64_t pwd[8] , uint8_t *const out_buf , size_t *const out_cap );

	void encrypt( const size_t ftype , const uint8_t *const pt , const size_t pt_len , uint8_t *const out_buf , size_t *const out_cap );
	void rand_encrypt( const size_t ftype , const uint8_t *const pt , const size_t pt_len , uint8_t *const out_buf , size_t *const out_cap );

	static inline uint32_t build_check( const uint32_t prev_hash )
	{
		uint32_t ftype = FENECS_RT;
		uint64_t pwd[8] = { 0x1234567890ABCDEFULL, 0, 0, 0, 0, 0, 0, 0 };
		uint8_t pt[16] , ct[256];
		uint32_t hash = 0;
		size_t i , ct_len;

		memset( pt , 0xAA , sizeof( pt ) );
		size_t ctlen = sizeof( ct );
		ct_len = fenecs_encrypt( ftype , pwd , pt , sizeof( pt ) , ct , &ctlen );

		for( i = 0; i < ct_len; i++ )
			hash = hash * 31 + ct[i];
		if( prev_hash != 0 && prev_hash != hash )
			printf( "  [BUILD CHECK] RT ct hash: 0x%08X (ct_len=%d) - should have been 0x%08X\n" , hash , (int)ct_len , prev_hash );
		return hash;
	}

#ifdef __cplusplus
}
#endif

#endif	//	__CIPHER_H_INCLUDED__