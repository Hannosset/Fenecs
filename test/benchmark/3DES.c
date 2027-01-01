/**
 *  PROJECT Shangri-La Network
 *    @file 3DES.c
 *   @brief Triple DES (TDEA / 3DES) with DES core, EDE, CBC and PKCS#7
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
 * ```
 * Keying options supported (NIST SP 800-67):
 *   Option 1: K1 != K2 != K3, all 8 bytes distinct  (168-bit effective)
 *   Option 2: K1 == K3, K2 different                (112-bit effective)
 *   Option 3: K1 == K2 == K3 -> degenerates to single DES
 *
 * WARNING: 3DES is deprecated (NIST SP 800-131A: disallowed for new use after 2023). It is still required for legacy interop, EMV, older TLS, etc.
 * ```
 **/
#include "benchmark.h"

/* ------------------------------ DES tables ------------------------------ */

static const uint8_t IP[64] = {
	58,50,42,34,26,18,10, 2, 60,52,44,36,28,20,12, 4,
	62,54,46,38,30,22,14, 6, 64,56,48,40,32,24,16, 8,
	57,49,41,33,25,17, 9, 1, 59,51,43,35,27,19,11, 3,
	61,53,45,37,29,21,13, 5, 63,55,47,39,31,23,15, 7
};

static const uint8_t FP[64] = {
	40, 8,48,16,56,24,64,32, 39, 7,47,15,55,23,63,31,
	38, 6,46,14,54,22,62,30, 37, 5,45,13,53,21,61,29,
	36, 4,44,12,52,20,60,28, 35, 3,43,11,51,19,59,27,
	34, 2,42,10,50,18,58,26, 33, 1,41, 9,49,17,57,25
};

static const uint8_t E[48] = {
	32, 1, 2, 3, 4, 5,  4, 5, 6, 7, 8, 9,
	 8, 9,10,11,12,13, 12,13,14,15,16,17,
	16,17,18,19,20,21, 20,21,22,23,24,25,
	24,25,26,27,28,29, 28,29,30,31,32, 1
};

static const uint8_t P[32] = {
	16, 7,20,21,29,12,28,17, 1,15,23,26, 5,18,31,10,
	 2, 8,24,14,32,27, 3, 9,19,13,30, 6,22,11, 4,25
};

static const uint8_t PC1[56] = {
	57,49,41,33,25,17, 9,  1,58,50,42,34,26,18,
	10, 2,59,51,43,35,27, 19,11, 3,60,52,44,36,
	63,55,47,39,31,23,15,  7,62,54,46,38,30,22,
	14, 6,61,53,45,37,29, 21,13, 5,28,20,12, 4
};

static const uint8_t PC2[48] = {
	14,17,11,24, 1, 5,  3,28,15, 6,21,10,
	23,19,12, 4,26, 8, 16, 7,27,20,13, 2,
	41,52,31,37,47,55, 30,40,51,45,33,48,
	44,49,39,56,34,53, 46,42,50,36,29,32
};

static const uint8_t SHIFTS[16] = { 1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1 };

static const uint8_t S[8][64] = {
	{ /* S1 */
	  14, 4,13, 1, 2,15,11, 8, 3,10, 6,12, 5, 9, 0, 7,
	   0,15, 7, 4,14, 2,13, 1,10, 6,12,11, 9, 5, 3, 8,
	   4, 1,14, 8,13, 6, 2,11,15,12, 9, 7, 3,10, 5, 0,
	  15,12, 8, 2, 4, 9, 1, 7, 5,11, 3,14,10, 0, 6,13 },
	{ /* S2 */
	  15, 1, 8,14, 6,11, 3, 4, 9, 7, 2,13,12, 0, 5,10,
	   3,13, 4, 7,15, 2, 8,14,12, 0, 1,10, 6, 9,11, 5,
	   0,14, 7,11,10, 4,13, 1, 5, 8,12, 6, 9, 3, 2,15,
	  13, 8,10, 1, 3,15, 4, 2,11, 6, 7,12, 0, 5,14, 9 },
	{ /* S3 */
	  10, 0, 9,14, 6, 3,15, 5, 1,13,12, 7,11, 4, 2, 8,
	  13, 7, 0, 9, 3, 4, 6,10, 2, 8, 5,14,12,11,15, 1,
	  13, 6, 4, 9, 8,15, 3, 0,11, 1, 2,12, 5,10,14, 7,
	   1,10,13, 0, 6, 9, 8, 7, 4,15,14, 3,11, 5, 2,12 },
	{ /* S4 */
	   7,13,14, 3, 0, 6, 9,10, 1, 2, 8, 5,11,12, 4,15,
	  13, 8,11, 5, 6,15, 0, 3, 4, 7, 2,12, 1,10,14, 9,
	  10, 6, 9, 0,12,11, 7,13,15, 1, 3,14, 5, 2, 8, 4,
	   3,15, 0, 6,10, 1,13, 8, 9, 4, 5,11,12, 7, 2,14 },
	{ /* S5 */
	   2,12, 4, 1, 7,10,11, 6, 8, 5, 3,15,13, 0,14, 9,
	  14,11, 2,12, 4, 7,13, 1, 5, 0,15,10, 3, 9, 8, 6,
	   4, 2, 1,11,10,13, 7, 8,15, 9,12, 5, 6, 3, 0,14,
	  11, 8,12, 7, 1,14, 2,13, 6,15, 0, 9,10, 4, 5, 3 },
	{ /* S6 */
	  12, 1,10,15, 9, 2, 6, 8, 0,13, 3, 4,14, 7, 5,11,
	  10,15, 4, 2, 7,12, 9, 5, 6, 1,13,14, 0,11, 3, 8,
	   9,14,15, 5, 2, 8,12, 3, 7, 0, 4,10, 1,13,11, 6,
	   4, 3, 2,12, 9, 5,15,10,11,14, 1, 7, 6, 0, 8,13 },
	{ /* S7 */
	   4,11, 2,14,15, 0, 8,13, 3,12, 9, 7, 5,10, 6, 1,
	  13, 0,11, 7, 4, 9, 1,10,14, 3, 5,12, 2,15, 8, 6,
	   1, 4,11,13,12, 3, 7,14,10,15, 6, 8, 0, 5, 9, 2,
	   6,11,13, 8, 1, 4,10, 7, 9, 5, 0,15,14, 2, 3,12 },
	{ /* S8 */
	  13, 2, 8, 4, 6,15,11, 1,10, 9, 3,14, 5, 0,12, 7,
	   1,15,13, 8,10, 3, 7, 4,12, 5, 6,11, 0,14, 9, 2,
	   7,11, 4, 1, 9,12,14, 2, 0, 6,10,13,15, 3, 5, 8,
	   2, 1,14, 7, 4,10, 8,13,15,12, 9, 0, 3, 5, 6,11 }
};

/* --------------------------- Bit permutation ---------------------------- */

/* MSB-first, 1-based positions on a 64-bit register. */
static uint64_t permute64( uint64_t in , const uint8_t *tbl , int nout )
{
	uint64_t out = 0;
	for( int i = 0; i < nout; i++ )
		out = (out << 1) | ((in >> (64 - tbl[i])) & 1ULL);
	return out;
}

/* MSB-first positions on a 56-bit value held in the low bits. */
static uint64_t permute56( uint64_t in , const uint8_t *tbl , int nout )
{
	uint64_t out = 0;
	for( int i = 0; i < nout; i++ )
		out = (out << 1) | ((in >> (56 - tbl[i])) & 1ULL);
	return out;
}

/* MSB-first positions on a 32-bit value held in the low bits. */
static uint32_t permute32( uint32_t in , const uint8_t *tbl , int nout )
{
	uint32_t out = 0;
	for( int i = 0; i < nout; i++ )
		out = (out << 1) | ((in >> (32 - tbl[i])) & 1u);
	return out;
}

static uint32_t rotl28( uint32_t v , int n )
{
	return ((v << n) | (v >> (28 - n))) & 0x0FFFFFFFu;
}

/* ---------------------------- DES primitives ---------------------------- */

static void key_schedule( uint64_t key , uint64_t subkeys[16] )
{
	uint64_t perm = permute64( key , PC1 , 56 );
	uint32_t c = (uint32_t)((perm >> 28) & 0x0FFFFFFFu);
	uint32_t d = (uint32_t)(perm & 0x0FFFFFFFu);

	for( int i = 0; i < 16; i++ )
	{
		c = rotl28( c , SHIFTS[i] );
		d = rotl28( d , SHIFTS[i] );
		subkeys[i] = permute56( ((uint64_t)c << 28) | d , PC2 , 48 );
	}
}

static uint32_t feistel( uint32_t r , uint64_t k48 )
{
	uint64_t x = 0;
	for( int i = 0; i < 48; i++ )
		x = (x << 1) | ((r >> (32 - E[i])) & 1ULL);
	x ^= k48;

	uint32_t s = 0;
	for( int i = 0; i < 8; i++ )
	{
		uint8_t six = (uint8_t)((x >> (42 - 6 * i)) & 0x3F);
		int     row = ((six & 0x20) >> 4) | (six & 0x01);
		int     col = (six >> 1) & 0x0F;
		s = (s << 4) | S[i][row * 16 + col];
	}
	return permute32( s , P , 32 );
}

static uint64_t des_block( uint64_t block , const uint64_t subkeys[16] , int decrypt )
{
	uint64_t ip = permute64( block , IP , 64 );
	uint32_t l = (uint32_t)(ip >> 32);
	uint32_t r = (uint32_t)(ip & 0xFFFFFFFFu);

	for( int i = 0; i < 16; i++ )
	{
		uint64_t k = decrypt ? subkeys[15 - i] : subkeys[i];
		uint32_t t = l ^ feistel( r , k );
		l = r;
		r = t;
	}
	return permute64( ((uint64_t)r << 32) | l , FP , 64 );
}

/* ------------------------------ 3DES (EDE) ------------------------------ */

typedef struct
{
	uint64_t k1[16] , k2[16] , k3[16];
} des3_ctx;

void des3_init( des3_ctx *ctx , const uint8_t key[24] )
{
	uint64_t k1 , k2 , k3;
	memcpy( &k1 , key , 8 );
	memcpy( &k2 , key + 8 , 8 );
	memcpy( &k3 , key + 16 , 8 );

	key_schedule( k1 , ctx->k1 );
	key_schedule( k2 , ctx->k2 );
	key_schedule( k3 , ctx->k3 );
}

void des3_encrypt_block( const des3_ctx *ctx , uint8_t block[8] )
{
	uint64_t b;
	memcpy( &b , block , 8 );
	b = des_block( b , ctx->k1 , 0 );   /* E(K1) */
	b = des_block( b , ctx->k2 , 1 );   /* D(K2) */
	b = des_block( b , ctx->k3 , 0 );   /* E(K3) */
	memcpy( block , &b , 8 );
}

void des3_decrypt_block( const des3_ctx *ctx , uint8_t block[8] )
{
	uint64_t b;
	memcpy( &b , block , 8 );
	b = des_block( b , ctx->k3 , 1 );   /* D(K3) */
	b = des_block( b , ctx->k2 , 0 );   /* E(K2) */
	b = des_block( b , ctx->k1 , 1 );   /* D(K1) */
	memcpy( block , &b , 8 );
}

/* --------------------------- CBC with PKCS#7 ---------------------------- */

static size_t pkcs7_pad( const uint8_t *in , size_t len , uint8_t **out )
{
	size_t pad = 8 - (len % 8);
	size_t total = len + pad;
	uint8_t *buf = malloc( total ? total : 1 );
	if( !buf ) return 0;
	memcpy( buf , in , len );
	memset( buf + len , (int)pad , pad );
	*out = buf;
	return total;
}
static size_t pkcs7_padf( const uint8_t *in , size_t len , uint8_t *out )
{
	size_t pad = 8 - (len % 8);
	size_t total = len + pad;
	memcpy( out , in , len );
	memset( out + len , (int)pad , pad );
	return total;
}

int des3_cbc_encrypt( const uint8_t key[24] , const uint8_t iv[8] ,const uint8_t *pt , size_t ptlen ,uint8_t **out , size_t *outlen )
{
	uint8_t *buf;
	size_t total = pkcs7_pad( pt , ptlen , &buf );
	if( !total ) return -1;

	des3_ctx ctx;
	des3_init( &ctx , key );

	uint8_t chain[8];
	memcpy( chain , iv , 8 );

	for( size_t off = 0; off < total; off += 8 )
	{
		for( int i = 0; i < 8; i++ ) buf[off + i] ^= chain[i];
		des3_encrypt_block( &ctx , buf + off );
		memcpy( chain , buf + off , 8 );
	}
	*out = buf;
	*outlen = total;
	return 0;
}
int des3_encrypt( const uint8_t key[24] , const uint8_t iv[8] ,const uint8_t *pt , size_t ptlen ,uint8_t *out , size_t *outlen )
{
	size_t total = pkcs7_padf( pt , ptlen , out );
	if( !total ) return -1;

	des3_ctx ctx;
	des3_init( &ctx , key );

	uint8_t chain[8];
	memcpy( chain , iv , 8 );

	for( size_t off = 0; off < total; off += 8 )
	{
		for( int i = 0; i < 8; i++ ) out[off + i] ^= chain[i];
		des3_encrypt_block( &ctx , out + off );
		memcpy( chain , out + off , 8 );
	}
	*outlen = total;
	return 0;
}

int des3_cbc_decrypt( const uint8_t key[24] , const uint8_t iv[8] ,const uint8_t *ct , size_t ctlen ,uint8_t **out , size_t *outlen )
{
	if( ctlen == 0 || ctlen % 8 ) return -1;

	uint8_t *buf = malloc( ctlen );
	if( !buf ) return -1;
	memcpy( buf , ct , ctlen );

	des3_ctx ctx;
	des3_init( &ctx , key );

	uint8_t chain[8] , prev[8];
	memcpy( chain , iv , 8 );

	for( size_t off = 0; off < ctlen; off += 8 )
	{
		memcpy( prev , buf + off , 8 );
		des3_decrypt_block( &ctx , buf + off );
		for( int i = 0; i < 8; i++ ) buf[off + i] ^= chain[i];
		memcpy( chain , prev , 8 );
	}

	size_t pad = buf[ctlen - 1];
	if( pad < 1 || pad > 8 )
	{
		free( buf ); return -1;
	}
	for( size_t i = 0; i < pad; i++ )
		if( buf[ctlen - 1 - i] != pad )
		{
			free( buf ); return -1;
		}

	*out = buf;
	*outlen = ctlen - pad;
	return 0;
}

int des3_decrypt( const uint8_t key[24] , const uint8_t iv[8] ,const uint8_t *ct , size_t ctlen ,uint8_t *out , size_t *outlen )
{
	if( ctlen == 0 || ctlen % 8 ) return -1;

	memcpy( out , ct , ctlen );

	des3_ctx ctx;
	des3_init( &ctx , key );

	uint8_t chain[8] , prev[8];
	memcpy( chain , iv , 8 );

	for( size_t off = 0; off < ctlen; off += 8 )
	{
		memcpy( prev , out + off , 8 );
		des3_decrypt_block( &ctx , out + off );
		for( int i = 0; i < 8; i++ ) out[off + i] ^= chain[i];
		memcpy( chain , prev , 8 );
	}

	size_t pad = out[ctlen - 1];
	if( pad < 1 || pad > 8 )
	{
		return -1;
	}
	for( size_t i = 0; i < pad; i++ )
		if( out[ctlen - 1 - i] != pad )
		{
			return -1;
		}

	*outlen = ctlen - pad;
	return 0;
}

/* ------------------------------- Utilities ------------------------------ */

static void print_hex( const char *label , const uint8_t *b , size_t n )
{
	printf( "%s" , label );
	for( size_t i = 0; i < n; i++ ) printf( "%02X" , b[i] );
	printf( "\n" );
}

static int hex2bytes( const char *hex , uint8_t *out , size_t max )
{
	size_t n = strlen( hex );
	if( n == 0 || n % 2 ) return -1;
	n /= 2;
	if( n > max ) return -1;
	for( size_t i = 0; i < n; i++ )
	{
		unsigned v;
		if( sscanf( hex + 2 * i , "%2x" , &v ) != 1 ) return -1;
		out[i] = (uint8_t)v;
	}
	return (int)n;
}

/* ------------------------------- Self-tests ----------------------------- */

static int test_des_kat( void )
{
	uint8_t key[8] , pt[8];
	hex2bytes( "133457799BBCDFF1" , key , 8 );
	hex2bytes( "0123456789ABCDEF" , pt , 8 );

	uint64_t k , b;
	memcpy( &k , key , 8 );
	memcpy( &b , pt , 8 );

	uint64_t sk[16];
	key_schedule( k , sk );

	uint64_t ct = des_block( b , sk , 0 );
	uint64_t back = des_block( ct , sk , 1 );

	uint8_t ctb[8] , backb[8];
	memcpy( ctb , &ct , 8 );
	memcpy( backb , &back , 8 );

	int ok = (memcmp( ctb , "\x85\xE8\x13\x54\x0F\x0A\xB4\x05" , 8 ) == 0)
		&& (memcmp( backb , pt , 8 ) == 0);
	printf( "[%s] DES single-block KAT + roundtrip\n" , ok ? "PASS" : "FAIL" );
	return ok;
}

static int test_3des_kat( void )
{
	uint8_t key[24] , pt[8];
	hex2bytes( "0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123" , key , 24 );
	hex2bytes( "5468652071756663" , pt , 8 );

	des3_ctx ctx;
	des3_init( &ctx , key );

	uint8_t ct[8] , back[8];
	memcpy( ct , pt , 8 );
	des3_encrypt_block( &ctx , ct );
	memcpy( back , ct , 8 );
	des3_decrypt_block( &ctx , back );

	int ok = (memcmp( ct , "\xA8\x26\xFD\x8C\xE5\x3B\x85\x5F" , 8 ) == 0)
		&& (memcmp( back , pt , 8 ) == 0);
	printf( "[%s] 3DES-EDE KAT + roundtrip\n" , ok ? "PASS" : "FAIL" );
	return ok;
}

static int test_cbc_roundtrip( void )
{
	uint8_t key[24] , iv[8];
	hex2bytes( "0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123" , key , 24 );
	hex2bytes( "AABBCCDDEEFF0011" , iv , 8 );

	const char *msg = "The quick brown fox jumps over the lazy dog.";
	uint8_t *ct = NULL , *pt = NULL;
	size_t ctlen = 0 , ptlen = 0;

	if( des3_cbc_encrypt( key , iv , (const uint8_t *)msg , strlen( msg ) ,&ct , &ctlen ) != 0 )
	{
		printf( "[FAIL] CBC encrypt\n" );
		return 0;
	}
	if( des3_cbc_decrypt( key , iv , ct , ctlen , &pt , &ptlen ) != 0 )
	{
		printf( "[FAIL] CBC decrypt\n" );
		free( ct );
		return 0;
	}

	int ok = (ptlen == strlen( msg )) && (memcmp( pt , msg , ptlen ) == 0);
	printf( "[%s] CBC encrypt/decrypt roundtrip (%zu bytes, %zu padded)\n" ,ok ? "PASS" : "FAIL" , ptlen , ctlen );
	if( ok )
	{
		print_hex( "  ciphertext: " , ct , ctlen );
		printf( "  recovered : %.*s\n" , (int)ptlen , pt );
	}
	free( ct );
	free( pt );
	return ok;
}

/* --------------------------------- Main --------------------------------- */

int DES_main( void )
{
	int pass = 1;

	pass &= test_des_kat();
	pass &= test_3des_kat();
	pass &= test_cbc_roundtrip();

	/* Explicit ECB demo with all three keys distinct. */
	{
		uint8_t key[24] , blk[8];
		hex2bytes( "0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123" , key , 24 );
		hex2bytes( "5468652071756663" , blk , 8 );

		des3_ctx ctx;
		des3_init( &ctx , key );
		des3_encrypt_block( &ctx , blk );

		printf( "\n3DES-ECB block: " );
		print_hex( "" , blk , 8 );
	}

	printf( "\n%s\n" , pass ? "ALL TESTS PASSED" : "SOME TESTS FAILED" );
	return pass ? 0 : 1;
}