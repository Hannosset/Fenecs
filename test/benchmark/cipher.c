/**
 *  PROJECT Shangri-La Network
 *    @file cipher.c
 *   @brief selected tests and comparative cipher interface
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
#include "benchmark.h"

void encrypt( const size_t ftype , const uint8_t *const pt , const size_t pt_len , uint8_t *const out_buf , size_t *const out_cap )
{
	const uint32_t cipher_type = (uint32_t)((uint32_t)ftype < 10 ? cipher_types[ftype] : (uint32_t)ftype);
	switch( cipher_type )
	{
		case TRIVIUM:
			trivium_encrypt_keystream( pt , pt_len , out_buf , out_cap );
			break;
		case CHACHA20:
		{
			/* ChaCha20: deterministic key/nonce from seed */
			static uint8_t key[32] = { 1,2,3,0,'A','b','c','d','e','f','g','#','^','L','p','a',4,5,6,7,8,9 , 0 };
			static uint8_t nonce[12] = { 1,2,3,0,'A','b','c','d','e','f','g','#' };
			chacha20_encrypt( key , nonce , pt , out_buf , *out_cap );
		}
		break;
		case AES_256_CTR:
		{
			/* AES-256-CTR: deterministic key/nonce from seed */
			static uint8_t key[32] = { 1,2,3,0,'A','b','c','d','e','f','g','#','^','L','p','a',4,5,6,7,8,9 , 0 };
			static uint8_t nonce[16] = { 1,2,3,0,'A','b','c','d','e','f','g','#','^','L','p','a' };
			aes256_ctr( key , nonce , pt , out_buf , *out_cap );
		}
		break;
		case AES_128_R2:
		{
			/* AES-128-R2: positive control (2-round AES-128, ECB) */
			uint8_t key[16] = { 1,2,3,0,'A','b','c','d','e','f','g','#','^','L','p','a' };
			aes128_r2_encrypt( key , pt , pt_len , out_buf , out_cap );
		}
		break;
		case TRIPLE_DES:
		{
			static uint8_t key[24] = { 1,2,3,0,'A','b','c','d','e','f','g','#','^','L','p','a',4,5,6,7,8,9 , 0 } ;
			static uint8_t iv[8] = { 1,2,'A','b','#','^','L', 'p' };
			des3_encrypt( key , iv , pt , pt_len , out_buf , out_cap );
		}
		break;
		case GOST:
		{
			static uint8_t key[16] = { 1,2,3,0,'A','b','c','d','e','f','g','#','^','L','p','a' };
			static uint8_t iv[16] = { 'c','d','e','f','g','#','^','L','p','a',4,5,6,7,8,9 };
			Kuznyechik_encrypt( key , iv , pt , pt_len , out_buf , out_cap );
		}
		break;
		default:
		{
			static char password[] = "Text-Password\n\t27314";
			static uint64_t pwd[8] = { 0 };
			if( pwd[0] == 0 )
				hash_process512( pwd , password , strlen( password ) );
			fenecs_encrypt( cipher_type , pwd , pt , pt_len , out_buf , out_cap );
		}
		break;
	}
}
void rand_encrypt( const size_t ftype , const uint8_t *const pt , const size_t pt_len , uint8_t *const out_buf , size_t *const out_cap )
{
	const uint32_t cipher_type = (uint32_t)((uint32_t)ftype < 10 ? cipher_types[ftype] : (uint32_t)ftype);
	switch( cipher_type )
	{
		case TRIVIUM:
			trivium_rand_encrypt( pt , pt_len , out_buf , out_cap );
			break;
		case CHACHA20:
		{
			/* ChaCha20: deterministic key/nonce from seed */
			uint8_t key[32] = { 0 };
			fill_random( key , 32 );  // Generate a new password for each run
			uint8_t nonce[12] = { 0 };
			fill_random( nonce , 12 );  // Generate a new nonce for each run
			chacha20_encrypt( key , nonce , pt , out_buf , *out_cap );
		}
		break;
		case AES_256_CTR:
		{
			/* AES-256-CTR: deterministic key/nonce from seed */
			uint8_t key[32] = { 0 };
			fill_random( key , 32 );  // Generate a new password for each run
			uint8_t nonce[16] = { 0 };
			fill_random( nonce , 16 );  // Generate a new nonce for each run
			aes256_ctr( key , nonce , pt , out_buf , *out_cap );
		}
		break;
		case AES_128_R2:
		{
			/* AES-128-R2: positive control (2-round AES-128, ECB) */
			uint8_t key[16] = { 0 };
			fill_random( key , 16 );
			aes128_r2_encrypt( key , pt , pt_len , out_buf , out_cap );
		}
		break;
		case TRIPLE_DES:
		{
			uint8_t key[24] = { 0 };
			fill_random( key , 24 );  // Generate a new password for each run
			uint8_t iv[8] = { 0 };
			fill_random( iv , 8 );  // Generate a new IV for each run
			des3_encrypt( key , iv , pt , pt_len , out_buf , out_cap );
		}
		break;
		case GOST:
		{
			uint8_t key[16] = { 0 };
			fill_random( key , 16 );  // Generate a new password for each run
			uint8_t iv[16] = { 0 };
			fill_random( iv , 16 );  // Generate a new IV for each run
			Kuznyechik_encrypt( key , iv , pt , pt_len , out_buf , out_cap );
		}
		break;
		default:
		{
			uint64_t pwd[8] = { 0 };
			fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );  // Generate a new nonce for each run
			fenecs_encrypt( cipher_type , pwd , pt , pt_len , out_buf , out_cap );
		}
		break;
	}
}
