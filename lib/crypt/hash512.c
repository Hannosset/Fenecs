/**
 *  PROJECT Shangri-La Network
 *    @file hash512.c
 *   @brief standard SHA_512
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
#include "crypt.h"

/*-------------------------------------------------------------------------------------		ERROR HANDLER	*/

/*-------------------------------------------------------------------------------------		LOCAL VARIABLE	*/
//	Cfr https://www.slideshare.net/sharifulr/secure-triviumSeed-algorithm-sha512

/*-------------------------------------------------------------------------------------		MACRO DEFINITION	*/
//	Use to force little endian and big endian to produce the same Seed.
#if defined(FENECS_LITTLE_ENDIAN) && (FENECS_LITTLE_ENDIAN == 1)
#	define TO_BIGENDIAN16( x )	((uint16_t)((((uint16_t)(x)) << 8) | (((uint16_t)(x)) >> 8)))
#	define TO_BIGENDIAN32( x )	((((uint32_t)(x)) << 24) | ((((uint32_t)(x)) << 8) & 0x00FF0000U) | \
	                                 ((((uint32_t)(x)) >> 8) & 0x0000FF00U) | (((uint32_t)(x)) >> 24))
#	define TO_BIGENDIAN64( x )	((((uint64_t)(x)) << 56) | ((((uint64_t)(x)) << 40) & 0x00FF000000000000ULL) | \
	                                 ((((uint64_t)(x)) << 24) & 0x0000FF0000000000ULL) | \
	                                 ((((uint64_t)(x)) <<  8) & 0x000000FF00000000ULL) | \
	                                 ((((uint64_t)(x)) >>  8) & 0x00000000FF000000ULL) | \
	                                 ((((uint64_t)(x)) >> 24) & 0x0000000000FF0000ULL) | \
	                                 ((((uint64_t)(x)) >> 40) & 0x000000000000FF00ULL) | \
	                                 (((uint64_t)(x)) >> 56))
#else
#	define TO_BIGENDIAN16( x )	((uint16_t)(x))
#	define TO_BIGENDIAN32( x )	((uint32_t)(x))
#	define TO_BIGENDIAN64( x )	((uint64_t)(x))
#endif

#define MAJORITY(a,b,c)		(((a) & (b)) | ((c) & ((a) ^ (b))))
#define CONDITIONAL(e,f,g)	((g) ^ ((e) & ((f) ^ (g))))

#define ROR(x,k)			(((x) >> (k)) | ((x) << (64 - (k))))
#define ROR32(x,k)			(((x) >> (k)) | ((x) << (32 - (k))))
#define ROR16(x,k)			((uint16_t)(((x) >> (k)) | ((x) << (16 - (k)))))

#define ROTA(x)				(ROR(x,28) ^ ROR(x,34) ^ ROR(x,39))
#define ROTA32(x)			(ROR32(x,14) ^ ROR32(x,17) ^ ROR32(x,19))
#define ROTA16(x)			((uint16_t)(ROR16(x,7) ^ ROR16(x,8) ^ ROR16(x,9)))

#define ROTE(x)				(ROR(x,14) ^ ROR(x,18) ^ ROR(x,41))
#define ROTE32(x)			(ROR32(x,7) ^ ROR32(x,9) ^ ROR32(x,21))
#define ROTE16(x)			((uint16_t)(ROR16(x,4) ^ ROR16(x,5) ^ ROR16(x,11)))

#define ROSH(w,l,m,n)		(ROR(w,l) ^ ROR(w,m) ^ ((w) >> n))
#define ROSH32(w,l,m,n)		(ROR32(w,l) ^ ROR32(w,m) ^ ((w) >> n))
#define ROSH16(w,l,m,n)		((uint16_t)(ROR16(w,l) ^ ROR16(w,m) ^ ((w) >> n)))


/*-------------------------------------------------------------------------------------		TYPES	*/
struct _SHA512_CONTEXT_
{
	uint64_t _input[16];	//	1024 bits = 128 bytes of input
	uint64_t _hash[8];		//	also used as IV - 512 bits
};
/*-------------------------------------------------------------------------------------		LOCAL VARIABLE	*/
/*-------------------------------------------------------------------------------------		LOCAL METHODS	*/
/* ── SHA-512 message schedule using AVX2 (4 words per iteration) ── */
static inline void _SHA512_expand_AVX2( uint64_t W[80] )
{
	for( uint_fast8_t t = 16 ; t < 80 ; t += 4 )
	{
		/* Process 4 W values simultaneously */
		__m256i w15 = _mm256_loadu_si256( (const __m256i *) & W[t - 15] );
		__m256i w7 = _mm256_loadu_si256( (const __m256i *) & W[t - 7] );
		__m256i w16 = _mm256_loadu_si256( (const __m256i *) & W[t - 16] );
		__m256i w2 = _mm256_loadu_si256( (const __m256i *) & W[t - 2] );

		/* σ0: ROR(w,1) ^ ROR(w,8) ^ (w>>7) */
		__m256i s0 = _mm256_xor_si256(
			_mm256_xor_si256(
				_mm256_or_si256( _mm256_srli_epi64( w15 , 1 ) , _mm256_slli_epi64( w15 , 63 ) ) ,
				_mm256_or_si256( _mm256_srli_epi64( w15 , 8 ) , _mm256_slli_epi64( w15 , 56 ) )
			) ,
			_mm256_srli_epi64( w15 , 7 )
		);

		/* σ1: ROR(w,19) ^ ROR(w,61) ^ (w>>6) */
		__m256i s1 = _mm256_xor_si256(
			_mm256_xor_si256(
				_mm256_or_si256( _mm256_srli_epi64( w2 , 19 ) , _mm256_slli_epi64( w2 , 45 ) ) ,
				_mm256_or_si256( _mm256_srli_epi64( w2 , 61 ) , _mm256_slli_epi64( w2 , 3 ) )
			) ,
			_mm256_srli_epi64( w2 , 6 )
		);

		__m256i result = _mm256_add_epi64(
			_mm256_add_epi64( _mm256_add_epi64( w16 , s0 ) , w7 ) , s1
		);

		_mm256_storeu_si256( (__m256i *) & W[t] , result );
	}
}

/* ── SHA-512 message schedule using SSE2 (2 words per iteration) ── */
static inline void _SHA512_expand_SSE2( uint64_t W[80] )
{
	for( uint_fast8_t t = 16 ; t < 80 ; t += 2 )
	{
		__m128i w15 = _mm_loadu_si128( (const __m128i *) & W[t - 15] );
		__m128i w7 = _mm_loadu_si128( (const __m128i *) & W[t - 7] );
		__m128i w16 = _mm_loadu_si128( (const __m128i *) & W[t - 16] );
		__m128i w2 = _mm_loadu_si128( (const __m128i *) & W[t - 2] );

		__m128i s0 = _mm_xor_si128(
			_mm_xor_si128(
				_mm_or_si128( _mm_srli_epi64( w15 , 1 ) , _mm_slli_epi64( w15 , 63 ) ) ,
				_mm_or_si128( _mm_srli_epi64( w15 , 8 ) , _mm_slli_epi64( w15 , 56 ) )
			) ,
			_mm_srli_epi64( w15 , 7 )
		);

		__m128i s1 = _mm_xor_si128(
			_mm_xor_si128(
				_mm_or_si128( _mm_srli_epi64( w2 , 19 ) , _mm_slli_epi64( w2 , 45 ) ) ,
				_mm_or_si128( _mm_srli_epi64( w2 , 61 ) , _mm_slli_epi64( w2 , 3 ) )
			) ,
			_mm_srli_epi64( w2 , 6 )
		);

		__m128i result = _mm_add_epi64(
			_mm_add_epi64( _mm_add_epi64( w16 , s0 ) , w7 ) , s1
		);
		_mm_storeu_si128( (__m128i *) & W[t] , result );
	}
}
/**
 * @brief Run one SHA-512 compression round on W[80] with state H[8].
 * @param H   Working hash state (8 words), updated in place.
 * @param W   Message schedule (80 words).
 * @param K   Round constants (80 words).
 */
static inline void _SHA512_compress( uint64_t H[8] , const uint64_t W[80] , const uint64_t K[80] )
{
	uint64_t _A = H[0] , _B = H[1] , _C = H[2] , _D = H[3];
	uint64_t _E = H[4] , _F = H[5] , _G = H[6] , _H = H[7];

	for( uint_fast8_t t = 0 ; t < 80 ; t++ )
	{
		uint64_t ch = CONDITIONAL( _E , _F , _G );
		uint64_t s1 = ROTE( _E );
		uint64_t t2 = _H + ch + s1 + K[t] + W[t];
		uint64_t s0 = ROTA( _A );
		uint64_t maj = MAJORITY( _A , _B , _C );
		uint64_t t1 = s0 + maj;

		_H = _G;  _G = _F;  _F = _E;
		_E = _D + t2;
		_D = _C;  _C = _B;  _B = _A;
		_A = t1 + t2;
	}

	/* Write back working variables — caller adds to state */
	H[0] = _A; H[1] = _B; H[2] = _C; H[3] = _D;
	H[4] = _E; H[5] = _F; H[6] = _G; H[7] = _H;
}
/*=====================================================================================	A.P.I.	*/
/*-------------------------------------------------------------------------------------	CONSTRUCTOR	*/
void APICALL hash_process512( uint64_t triviumSeed[8] , const char *data , size_t size )
{
	/*
	  * SQRT of the first 8 prime numbers
	  * ie: the 8th prime number is 19: SQRT( 19.0 ) -> 4.35889894354, converting this number to binary with only 64 bits in the fraction, 
	  *	returns: 4.5BE0CD19137E2179
	  * The fraction part is 5BE0CD19137E2179
	  */
	static const uint64_t _hash_seed[8] =
	{
		0x6a09e667f3bcc908UL, 0xbb67ae8584caa73bUL,
		0x3c6ef372fe94f82bUL, 0xa54ff53a5f1d36f1UL,
		0x510e527fade682d1UL, 0x9b05688c2b3e6c1fUL,
		0x1f83d9abfb41bd6bUL, 0x5be0cd19137e2179UL
	};
	/*
	 * Similarly to the seed, the Kt's are generated using the cubic root of the 80th first prime number
	 */
	static const uint64_t _K[80] =
	{
		0x428a2f98d728ae22UL, 0x7137449123ef65cdUL, 0xb5c0fbcfec4d3b2fUL, 0xe9b5dba58189dbbcUL,
		0x3956c25bf348b538UL, 0x59f111f1b605d019UL, 0x923f82a4af194f9bUL, 0xab1c5ed5da6d8118UL,
		0xd807aa98a3030242UL, 0x12835b0145706fbeUL, 0x243185be4ee4b28cUL, 0x550c7dc3d5ffb4e2UL,
		0x72be5d74f27b896fUL, 0x80deb1fe3b1696b1UL, 0x9bdc06a725c71235UL, 0xc19bf174cf692694UL,
		0xe49b69c19ef14ad2UL, 0xefbe4786384f25e3UL, 0x0fc19dc68b8cd5b5UL, 0x240ca1cc77ac9c65UL,
		0x2de92c6f592b0275UL, 0x4a7484aa6ea6e483UL, 0x5cb0a9dcbd41fbd4UL, 0x76f988da831153b5UL,
		0x983e5152ee66dfabUL, 0xa831c66d2db43210UL, 0xb00327c898fb213fUL, 0xbf597fc7beef0ee4UL,
		0xc6e00bf33da88fc2UL, 0xd5a79147930aa725UL, 0x06ca6351e003826fUL, 0x142929670a0e6e70UL,
		0x27b70a8546d22ffcUL, 0x2e1b21385c26c926UL, 0x4d2c6dfc5ac42aedUL, 0x53380d139d95b3dfUL,
		0x650a73548baf63deUL, 0x766a0abb3c77b2a8UL, 0x81c2c92e47edaee6UL, 0x92722c851482353bUL,
		0xa2bfe8a14cf10364UL, 0xa81a664bbc423001UL, 0xc24b8b70d0f89791UL, 0xc76c51a30654be30UL,
		0xd192e819d6ef5218UL, 0xd69906245565a910UL, 0xf40e35855771202aUL, 0x106aa07032bbd1b8UL,
		0x19a4c116b8d2d0c8UL, 0x1e376c085141ab53UL, 0x2748774cdf8eeb99UL, 0x34b0bcb5e19b48a8UL,
		0x391c0cb3c5c95a63UL, 0x4ed8aa4ae3418acbUL, 0x5b9cca4f7763e373UL, 0x682e6ff3d6b2b8a3UL,
		0x748f82ee5defb2fcUL, 0x78a5636f43172f60UL, 0x84c87814a1f0ab72UL, 0x8cc702081a6439ecUL,
		0x90befffa23631e28UL, 0xa4506cebde82bde9UL, 0xbef9a3f7b2c67915UL, 0xc67178f2e372532bUL,
		0xca273eceea26619cUL, 0xd186b8c721c0c207UL, 0xeada7dd6cde0eb1eUL, 0xf57d4f7fee6ed178UL,
		0x06f067aa72176fbaUL, 0x0a637dc5a2c898a6UL, 0x113f9804bef90daeUL, 0x1b710b35131c471bUL,
		0x28db77f523047d84UL, 0x32caab7b40c72493UL, 0x3c9ebe0a15c9bebcUL, 0x431d67c49c100d4cUL,
		0x4cc5d4becb3e42b6UL, 0x597f299cfc657e2aUL, 0x5fcb6fab3ad6faecUL, 0x6c44198c4a475817UL
	};
	struct _SHA512_CONTEXT_ context = { 0 };
	const size_t total_bytes = size;

	//	initialize the 16 first words
	memcpy( context._hash , _hash_seed , sizeof( context._hash ) );

	/* Select message schedule function — CPU features don't change at runtime, so cache once */
	static void (*expandW)(uint64_t[80]) = NULL;
	if( expandW == NULL )
		expandW = _supportsAVX2() ? _SHA512_expand_AVX2 : _SHA512_expand_SSE2;

	/* Phase 1: full blocks with prefetching */
	while( size >= sizeof( context._input ) )
	{
		if( size > sizeof( context._input ) * 2 )
			_mm_prefetch( data + sizeof( context._input ) , _MM_HINT_T0 );

		memcpy( context._input , data , sizeof( context._input ) );
		size -= sizeof( context._input );
		data += sizeof( context._input );

		for( uint_fast8_t i = 0 ; i < 16 ; i++ )
			context._input[i] = TO_BIGENDIAN64( context._input[i] );

		/* Vectorized message schedule */
		uint64_t W[80] = { 0 };
		memcpy( W , context._input , sizeof( context._input ) );
		expandW( W );

		/* datetime_round function (sequential — cannot vectorize for single triviumSeed) */
		uint64_t H[8];
		memcpy( H , context._hash , sizeof( H ) );

		_SHA512_compress( H , W , _K );

		for( uint_fast8_t i = 0 ; i < 8 ; i++ )
			context._hash[i] += H[i];
	}

	/* Phase 2: _padding_process (1 or 2 blocks) */
	{
		uint8_t *buf = (uint8_t *)context._input;
		const size_t threshold = sizeof( context._input ) - 16 - 1;  /* 111 */

		/* Build first padding block */
		secure_zero_memory( buf , sizeof( context._input ) );
		memcpy( buf , data , size );
		buf[size] = 0x80;
		for( uint_fast8_t i = 0 ; i < 16 ; i++ )
			context._input[i] = TO_BIGENDIAN64( context._input[i] );

		if( size > threshold )
		{
			/* Two padding blocks needed — compress first without length */
			uint64_t W[80] = { 0 };
			memcpy( W , context._input , sizeof( context._input ) );
			expandW( W );   /* Use vectorized path for consistency */

			uint64_t H[8];
			memcpy( H , context._hash , sizeof( H ) );
			_SHA512_compress( H , W , _K );
			for( uint_fast8_t i = 0 ; i < 8 ; i++ )
				context._hash[i] += H[i];

			/* Second block: all zeros + length in big-endian */
			secure_zero_memory( buf , sizeof( context._input ) );
			context._input[14] = 0;
			context._input[15] = (uint64_t)total_bytes << 3;	
		}
		else
		{
			/* One padding block — set length in big-endian */
			context._input[14] = 0;
			context._input[15] = (uint64_t)total_bytes << 3;	
		}

		/* Compress final block */
		uint64_t W[80] = { 0 };
		memcpy( W , context._input , sizeof( context._input ) );
		expandW( W );

		uint64_t H[8];
		memcpy( H , context._hash , sizeof( H ) );
		_SHA512_compress( H , W , _K );
		for( uint_fast8_t i = 0 ; i < 8 ; i++ )
			context._hash[i] += H[i];
	}

	memcpy( triviumSeed , context._hash , sizeof( context._hash ) );
	secure_zero_memory( &context , sizeof( context ) );
}
