/**
 *  PROJECT Shangri-La Network
 *    @file chacha20.c
 *   @brief chacha2.0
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

/* ─── Inline ChaCha20 ─── */

#define ROTL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

static void chacha20_quarter( uint32_t *a , uint32_t *b , uint32_t *c , uint32_t *d )
{
	*a += *b; *d ^= *a; *d = ROTL32( *d , 16 );
	*c += *d; *b ^= *c; *b = ROTL32( *b , 12 );
	*a += *b; *d ^= *a; *d = ROTL32( *d , 8 );
	*c += *d; *b ^= *c; *b = ROTL32( *b , 7 );
}

static void chacha20_block( const uint32_t key[8] , uint32_t counter , const uint32_t nonce[3] , uint8_t out[64] )
{
	uint32_t s[16];
	s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
	for( int i = 0; i < 8; i++ ) s[4 + i] = key[i];
	s[12] = counter;
	s[13] = nonce[0]; s[14] = nonce[1]; s[15] = nonce[2];

	uint32_t x[16];
	memcpy( x , s , sizeof( s ) );
	for( int i = 0; i < 10; i++ )
	{
		chacha20_quarter( &x[0] , &x[4] , &x[8] , &x[12] );
		chacha20_quarter( &x[1] , &x[5] , &x[9] , &x[13] );
		chacha20_quarter( &x[2] , &x[6] , &x[10] , &x[14] );
		chacha20_quarter( &x[3] , &x[7] , &x[11] , &x[15] );
		chacha20_quarter( &x[0] , &x[5] , &x[10] , &x[15] );
		chacha20_quarter( &x[1] , &x[6] , &x[11] , &x[12] );
		chacha20_quarter( &x[2] , &x[7] , &x[8] , &x[13] );
		chacha20_quarter( &x[3] , &x[4] , &x[9] , &x[14] );
	}
	for( int i = 0; i < 16; i++ ) x[i] += s[i];
	for( int i = 0; i < 16; i++ )
	{
		out[i * 4 + 0] = (uint8_t)(x[i]);
		out[i * 4 + 1] = (uint8_t)(x[i] >> 8);
		out[i * 4 + 2] = (uint8_t)(x[i] >> 16);
		out[i * 4 + 3] = (uint8_t)(x[i] >> 24);
	}
}

void chacha20_encrypt( const uint8_t *key32 , const uint8_t *nonce12 , const uint8_t *pt , uint8_t *ct , size_t len )
{
	uint32_t k[8] , n[3];
	for( int i = 0; i < 8; i++ )
		k[i] = (uint32_t)key32[i * 4] | ((uint32_t)key32[i * 4 + 1] << 8) |
		((uint32_t)key32[i * 4 + 2] << 16) | ((uint32_t)key32[i * 4 + 3] << 24);
	for( int i = 0; i < 3; i++ )
		n[i] = (uint32_t)nonce12[i * 4] | ((uint32_t)nonce12[i * 4 + 1] << 8) |
		((uint32_t)nonce12[i * 4 + 2] << 16) | ((uint32_t)nonce12[i * 4 + 3] << 24);

	uint32_t ctr = 0;
	size_t off = 0;
	while( off < len )
	{
		uint8_t block[64];
		chacha20_block( k , ctr , n , block );
		size_t n2 = (len - off < 64) ? (len - off) : 64;
		for( size_t i = 0; i < n2; i++ ) ct[off + i] = pt[off + i] ^ block[i];
		off += n2;
		ctr++;
	}
}

