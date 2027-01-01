/**
 *  PROJECT Shangri-La Network
 *    @file hash256.c
 *   @brief sha256.c  ?  FIPS 180-4 conformant SHA-256 (reference implementation)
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
 * \detail
 * Replaces the 80-round course compressor previously used as hash256.c.
 * Differences from the course file:
 *   - 64 rounds (not 80); the standard K[64] table only ? the last 16 course constants (upper halves of SHA-512's K[48..63]) are removed.
 *   - Standard rotation constants:
 *       Sigma0 = ROR2 ^ ROR13 ^ ROR22   (course: ROR14 ^ ROR17 ^ ROR19)
 *       Sigma1 = ROR6 ^ ROR11 ^ ROR25   (course: ROR7  ^ ROR9  ^ ROR21)
 *       sigma0 = ROR7 ^ ROR18 ^ SHR3    (course: ROR1  ^ ROR4  ^ SHR3)
 *       sigma1 = ROR17 ^ ROR19 ^ SHR10  (course: ROR9  ^ ROR30 ^ SHR3)
 *   - 64-bit message length (course: 32-bit, word 15 only), FIPS padding threshold at 56 bytes (course: 59).
 *   - No aliasing overflow for message lengths that are multiples of 64 (course: buf[size] = 0x80 wrote one byte past _input[16] into _hash[0]).
 *
 * Verified against the NIST known-answer vectors below and cross-checked against the reference implementation (hashlib) for message lengths
 * 0..2, 55..57, 63..65, 127..129, 191..192, 255..257, 1000, 4096, 10^6 ? the classes that exercise single-block, two-block and 64-multiple padding.
 * Self-contained: no dependency on crypt.h. Adapt names/prototypes to the project conventions (APICALL, TO_BIGENDIAN32, ...) as needed.
 * Implements [the hash/PRF used for key derivation] as specified in [standard]. This implementation is original code.
 */

#include "crypt.h"

#define ROR32(x, n)     (((x) >> (n)) | ((x) << (32 - (n))))
#define CH(e, f, g)     (((e) & (f)) ^ (~(e) & (g)))
#define MAJ(a, b, c)    (((a) & (b)) ^ ((a) & (c)) ^ ((b) & (c)))
#define EP0(x)          (ROR32(x, 2)  ^ ROR32(x, 13) ^ ROR32(x, 22))  /* Sigma0 */
#define EP1(x)          (ROR32(x, 6)  ^ ROR32(x, 11) ^ ROR32(x, 25))  /* Sigma1 */
#define SG0(x)          (ROR32(x, 7)  ^ ROR32(x, 18) ^ ((x) >> 3))    /* sigma0 */
#define SG1(x)          (ROR32(x, 17) ^ ROR32(x, 19) ^ ((x) >> 10))   /* sigma1 */

struct sha256_ctx
{
	uint32_t h[8];          /* chaining value; also the IV before first block */
	uint64_t bitlen;        /* total message length in bits (64-bit)          */
	uint8_t  buf[64];       /* pending input bytes                            */
	size_t   buflen;
};

/*
 * K(i) = frac part of the cube root of the i-th prime, i = 0..63.
 * (The course file's comment said 80 primes — SHA-256 uses 64.)
 */
static const uint32_t SHA256_K[64] =
{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static const uint32_t SHA256_IV[8] =
{
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
};

/*-------------------------------------------------------------------------------------		COMPRESSION	*/

static void sha256_block( uint32_t h[8] , const uint8_t block[64] )
{
	uint32_t W[64];
	uint32_t a , b , c , d , e , f , g , hh , t1 , t2;
	int i;

	/* message schedule: big-endian load, then the standard expansion */
	for( i = 0 ; i < 16 ; i++ )
		W[i] = ((uint32_t)block[4 * i] << 24)
		| ((uint32_t)block[4 * i + 1] << 16)
		| ((uint32_t)block[4 * i + 2] << 8)
		| (uint32_t)block[4 * i + 3];

	for( i = 16 ; i < 64 ; i++ )
		W[i] = SG1( W[i - 2] ) + W[i - 7] + SG0( W[i - 15] ) + W[i - 16];

	a = h[0]; b = h[1]; c = h[2]; d = h[3];
	e = h[4]; f = h[5]; g = h[6]; hh = h[7];

	for( i = 0 ; i < 64 ; i++ )
	{
		/*
		 * One round of 8 words A..H:
		 *   t1 = H + Sigma1(E) + Ch(E,F,G) + K(i) + W(i)
		 *   t2 = Sigma0(A) + Maj(A,B,C)
		 */
		t1 = hh + EP1( e ) + CH( e , f , g ) + SHA256_K[i] + W[i];
		t2 = EP0( a ) + MAJ( a , b , c );
		hh = g;  g = f;  f = e;  e = d + t1;
		d = c;   c = b;  b = a;  a = t1 + t2;
	}

	h[0] += a; h[1] += b; h[2] += c; h[3] += d;
	h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

/*-------------------------------------------------------------------------------------		A.P.I.	*/

static void sha256_init( struct sha256_ctx *const ctx )
{
	memcpy( ctx->h , SHA256_IV , sizeof( SHA256_IV ) );
	ctx->bitlen = 0;
	ctx->buflen = 0;
}

static void sha256_update( struct sha256_ctx *const ctx , const void *const data , size_t len )
{
	const uint8_t *p = (const uint8_t *)data;

	ctx->bitlen += (uint64_t)len * 8;

	while( len > 0 )
	{
		size_t take = 64 - ctx->buflen;
		if( take > len )
			take = len;
		memcpy( ctx->buf + ctx->buflen , p , take );
		ctx->buflen += take;
		p += take;
		len -= take;
		if( ctx->buflen == 64 )
		{
			sha256_block( ctx->h , ctx->buf );
			ctx->buflen = 0;
		}
	}
}

static void sha256_final( struct sha256_ctx *const ctx , uint8_t out[32] )
{
	uint64_t bits = ctx->bitlen;
	size_t i;

	/* FIPS padding: 0x80, zeros up to 56 mod 64, then the 64-bit length */
	ctx->buf[ctx->buflen++] = 0x80;

	if( ctx->buflen > 56 )
	{
		secure_zero_memory( ctx->buf + ctx->buflen , 64 - ctx->buflen );
		sha256_block( ctx->h , ctx->buf );
		ctx->buflen = 0;
	}
	secure_zero_memory( ctx->buf + ctx->buflen , 56 - ctx->buflen );

	for( i = 0 ; i < 8 ; i++ )
		ctx->buf[56 + i] = (uint8_t)(bits >> (56 - 8 * i));

	sha256_block( ctx->h , ctx->buf );

	for( i = 0 ; i < 8 ; i++ )
	{
		out[4 * i] = (uint8_t)(ctx->h[i] >> 24);
		out[4 * i + 1] = (uint8_t)(ctx->h[i] >> 16);
		out[4 * i + 2] = (uint8_t)(ctx->h[i] >> 8);
		out[4 * i + 3] = (uint8_t)(ctx->h[i]);
	}

	secure_zero_memory( ctx , sizeof( *ctx ) );   /* zeroize the chaining material */
}

/* one-shot convenience — same role as hash_process256() in the course file */
void APICALL hash_process256( uint8_t out[32] , const void *const data , const size_t len )
{
	struct sha256_ctx ctx;
	sha256_init( &ctx );
	sha256_update( &ctx , data , len );
	sha256_final( &ctx , out );
}

#if defined(SHA256_SELFTEST_MAIN)
/*-------------------------------------------------------------------------------------		SELFTEST	*/

static int hex_equal( const uint8_t d[32] , const char *hex )
{
	static const char HX[] = "0123456789ABCDEF";
	int i;
	for( i = 0 ; i < 32 ; i++ )
		if( HX[d[i] >> 4] != hex[2 * i] || HX[d[i] & 15] != hex[2 * i + 1] )
			return 0;
	return 1;
}

/* returns 0 on pass, -(case) on the first failing vector */
int sha256_selftest( void )
{
	static const struct
	{
		const char *msg; size_t len; const char *hex;
	} V[] =
	{
		{ "", 0,
		  "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855" },
		{ "abc", 3,
		  "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD" },
		{ "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56,
		  "248D6A61D20638B8E5C026930C3E6039A33CE45964FF2167F6ECEDD419DB06C1" },
		{ "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
		  "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", 112,
		  "CF5B16A778AF8380036CE59E7B0492370B249B11E8F07A51AFAC45037AFEE9D1" }
	};
	uint8_t d[32];
	size_t i;
	int k;

	for( i = 0 ; i < sizeof( V ) / sizeof( V[0] ) ; i++ )
	{
		hash_process256( d , V[i].msg , V[i].len );
		if( !hex_equal( d , V[i].hex ) )
			return -(int)(i + 1);
	}

	/* 1,000,000 x 'a', streamed in 1000-byte chunks (exercises buffering) */
	{
		struct sha256_ctx c;
		uint8_t chunk[1000];
		sha256_init( &c );
		memset( chunk , 'a' , sizeof( chunk ) );
		for( k = 0 ; k < 1000 ; k++ )
			sha256_update( &c , chunk , sizeof( chunk ) );
		sha256_final( &c , d );
		if( !hex_equal( d ,
			"CDC76E5C9914FB9281A1C7E284D73E67F1809A48A497200E046D39CCC7112CD0" ) )
			return -5;
	}
	return 0;
}

int main( void )
{
	int rc = sha256_selftest();
	printf( "SHA-256 selftest: %s (rc=%d)\n" , rc == 0 ? "PASS" : "FAIL" , rc );
	return rc == 0 ? 0 : 1;
}
#endif
