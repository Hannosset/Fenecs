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
#include "benchmark.h"

 /* ============================================================================
  * kuznyechik.c — GOST R 34.12-2015 "Kuznyechik" (RFC 7801)
  *
  * Block: 128 bit   Key: 256 bit   Rounds: 9 + final key XOR
  * Compile: gcc -O2 -std=c11 -Wall -Wextra -o kuznyechik kuznyechik.c
  * Run:     ./kuznyechik
  *
  * Reference-quality, table-lookup S-boxes (not constant-time).
   * **Structure**
  *
  * - `gf_mul()` multiplies in GF(2⁸) modulo $$x^8 + x^7 + x^6 + x + 1$$ (0x1C3, reduced as 0xC3 after the shift).
  * - `l_forward()` / `l_inverse()` evaluate the two linear forms over the 16-byte vector.
  * - `R_forward()` computes `l(a)` and shifts the vector right, dropping the last byte; `R_inverse()` is its exact inverse.
  * 	`L` is 16 applications of `R`, and the inverse is 16 applications of `R⁻¹`.
  * - The key schedule runs 32 Feistel iterations starting from the two 128-bit key halves,
  * 	with round constants $$C_k = L(\mathrm{Vec}_{128}(k))$$ for $$k = 1 \dots 32$$,
  * 	sampling a key pair every 8 iterations to produce $$K_1 \dots K_{10}$$.
  * - Encryption is `X, S, L` for 9 rounds, then a final XOR with $$K_{10}$$.
  * 	Decryption applies $$K_{10}$$, then `L⁻¹, S⁻¹, X` with keys in reverse.
  *
  * Expected output is `PASS` on both lines, matching the Appendix A vector `7f679d90bebc24305a468d42b9d4edcd`.
  *
  * **Notes**
  *
  * - `expand_key()` recomputes the schedule on every call — fine for clarity, wasteful in a loop.
  * 	Hoist it into a context struct if you're encrypting more than a block or two.
  * - The `Pi`/`Pi_inv` lookups are cache-timing leaky.
  * 	Constant-time versions use bitslicing or a vector-permute (`vpshufb` / AVX-512 `vpermb`) implementation;
  * 	that's what production code does.
  * - ECB by itself leaks block structure. Kuznyechik is normally used inside CTR, CBC, or (in TLS 1.3 / GOST suites)
  * 	as part of the `Magma`+`Kuznyechik` AEAD constructions.
  * - There is no authentication here. Encrypt-then-MAC with a separate key, or use the standard AEAD mode from R 50.1.113-2016.
  * - Magma (GOST R 34.12-2015's other cipher, 64-bit block) is a different algorithm entirely —
  * 	the two are not interchangeable despite sharing a standard.
  * ==========================================================================*/

  /* --------------------------- S-box (Pi) and inverse ---------------------- */

static const uint8_t Pi[256] = {
	252 , 238 , 221 , 17 , 207 , 110 , 49 , 22 , 251 , 196 , 250 , 218 , 35 , 197 , 4 , 77 ,
	233 , 119 , 240 , 219 , 147 , 46 , 153 , 186 , 23 , 54 , 241 , 187 , 20 , 205 , 95 , 193 ,
	249 , 24 , 101 , 90 , 226 , 92 , 239 , 33 , 129 , 28 , 60 , 66 , 139 , 1 , 142 , 79 ,
	5 , 132 , 2 , 174 , 227 , 106 , 143 , 160 , 6 , 11 , 237 , 152 , 127 , 212 , 211 , 31 ,
	235 , 52 , 44 , 81 , 234 , 200 , 72 , 171 , 242 , 42 , 104 , 162 , 253 , 58 , 206 , 204 ,
	181 , 112 , 14 , 86 , 8 , 12 , 118 , 18 , 191 , 114 , 19 , 71 , 156 , 183 , 93 , 135 ,
	21 , 161 , 150 , 41 , 16 , 123 , 154 , 199 , 243 , 145 , 120 , 111 , 157 , 158 , 178 , 177 ,
	50 , 117 , 25 , 61 , 255 , 53 , 138 , 126 , 109 , 84 , 198 , 128 , 195 , 189 , 13 , 87 ,
	223 , 245 , 36 , 169 , 62 , 168 , 67 , 201 , 215 , 121 , 214 , 246 , 124 , 34 , 185 , 3 ,
	224 , 15 , 236 , 222 , 122 , 148 , 176 , 188 , 220 , 232 , 40 , 80 , 78 , 51 , 10 , 74 ,
	167 , 151 , 96 , 115 , 30 , 0 , 98 , 68 , 26 , 184 , 56 , 130 , 100 , 159 , 38 , 65 ,
	173 , 69 , 70 , 146 , 39 , 94 , 85 , 47 , 140 , 163 , 165 , 125 , 105 , 213 , 149 , 59 ,
	7 , 88 , 179 , 64 , 134 , 172 , 29 , 247 , 48 , 55 , 107 , 228 , 136 , 217 , 231 , 137 ,
	225 , 27 , 131 , 73 , 76 , 63 , 248 , 254 , 141 , 83 , 170 , 144 , 202 , 216 , 133 , 97 ,
	32 , 113 , 103 , 164 , 45 , 43 , 9 , 91 , 203 , 155 , 37 , 208 , 190 , 229 , 108 , 82 ,
	89 , 166 , 116 , 210 , 230 , 244 , 180 , 192 , 209 , 102 , 175 , 194 , 57 , 75 , 99 , 182
};

static uint8_t Pi_inv[256];

/* ------------------------- Linear layer coefficients --------------------- */

/* l(a) = 148*a15 ^ 32*a14 ^ 133*a13 ^ 16*a12 ^ 194*a11 ^ 192*a10 ^ a9 ^
 *        251*a8 ^ a7 ^ 192*a6 ^ 194*a5 ^ 16*a4 ^ 133*a3 ^ 32*a2 ^ 148*a1 ^ a0
 * Index i holds the coefficient for a[15-i], i.e. the (i+1)-th byte of the
 * 16-byte string. */
static const uint8_t LCOEF[16] = {
	148 , 32 , 133 , 16 , 194 , 192 , 1 , 251 , 1 , 192 , 194 , 16 , 133 , 32 , 148 , 1
};

/* Coefficients of the inverse map l^-1. */
static const uint8_t LCOEF_INV[16] = {
	0x94 , 0x20 , 0x85 , 0x10 , 0xC2 , 0xC0 , 0x01 , 0xFB , 0x01 , 0xC0 , 0xC2 , 0x10 , 0x85 , 0x20 , 0x94 , 0x01
};

/* ------------------------------- GF(2^8) -------------------------------- */

/* Modulus x^8 + x^7 + x^6 + x + 1 = 0x1C3 */
static uint8_t gf_mul( uint8_t a , uint8_t b )
{
	uint8_t p = 0;
	for( int i = 0; i < 8; i++ )
	{
		if( b & 1 ) p ^= a;
		uint8_t hi = a & 0x80;
		a <<= 1;
		if( hi ) a ^= 0xC3;
		b >>= 1;
	}
	return p;
}

/* --------------------------- Transformations ---------------------------- */

static uint8_t l_forward( const uint8_t *a )
{
	uint8_t r = 0;
	for( int i = 0; i < 16; i++ ) r ^= gf_mul( a[i] , LCOEF[i] );
	return r;
}

static uint8_t l_inverse( const uint8_t *a )
{
	uint8_t r = 0;
	for( int i = 0; i < 16; i++ ) r ^= gf_mul( a[i] , LCOEF_INV[i] );
	return r;
}

/* R(a15..a0) = (l(a), a15, a14, ..., a1) */
static void R_forward( uint8_t *a )
{
	uint8_t head = l_forward( a );
	memmove( a + 1 , a , 15 );
	a[0] = head;
}

/* R^-1(a15..a0) = (a14, ..., a0, l^-1(a15)) */
static void R_inverse( uint8_t *a )
{
	uint8_t tail = l_inverse( a );
	memmove( a , a + 1 , 15 );
	a[15] = tail;
}

/* L = R^16 */
static void L_forward( uint8_t *a )
{
	for( int i = 0; i < 16; i++ ) R_forward( a );
}
static void L_inverse( uint8_t *a )
{
	for( int i = 0; i < 16; i++ ) R_inverse( a );
}

static void S_forward( uint8_t *a )
{
	for( int i = 0; i < 16; i++ ) a[i] = Pi[a[i]];
}
static void S_inverse( uint8_t *a )
{
	for( int i = 0; i < 16; i++ ) a[i] = Pi_inv[a[i]];
}

/* ------------------------------ Key schedule ---------------------------- */

/* Feistel step: (a1, a2) <- (L(S(a1 ^ C)) ^ a2, a1) */
static void F( uint8_t *a1 , uint8_t *a2 , const uint8_t c[16] )
{
	uint8_t t[16];
	for( int i = 0; i < 16; i++ ) t[i] = a1[i] ^ c[i];
	S_forward( t );
	L_forward( t );
	for( int i = 0; i < 16; i++ ) t[i] ^= a2[i];
	memcpy( a2 , a1 , 16 );
	memcpy( a1 , t , 16 );
}

/* 32 Feistel iterations, keys sampled every 8 rounds -> K1..K10 */
static void expand_key( const uint8_t key[32] , uint8_t rk[10][16] )
{
	uint8_t a1[16] , a2[16];
	memcpy( a1 , key , 16 );
	memcpy( a2 , key + 16 , 16 );
	memcpy( rk[0] , a1 , 16 );
	memcpy( rk[1] , a2 , 16 );

	for( int i = 1; i <= 4; i++ )
	{
		for( int j = 1; j <= 8; j++ )
		{
			uint8_t c[16] = { 0 };
			c[15] = (uint8_t)(8 * (i - 1) + j);  /* C_k = L(Vec_128(k)) */
			L_forward( c );
			F( a1 , a2 , c );
		}
		memcpy( rk[2 * i] , a1 , 16 );
		memcpy( rk[2 * i + 1] , a2 , 16 );
	}
}

/* ------------------------------- Cipher --------------------------------- */

void kuznyechik_encrypt( const uint8_t key[32] , const uint8_t in[16] , uint8_t out[16] )
{
	uint8_t rk[10][16];
	expand_key( key , rk );

	uint8_t a[16];
	memcpy( a , in , 16 );
	for( int r = 0; r < 9; r++ )
	{
		for( int i = 0; i < 16; i++ ) a[i] ^= rk[r][i];
		S_forward( a );
		L_forward( a );
	}
	for( int i = 0; i < 16; i++ ) a[i] ^= rk[9][i];
	memcpy( out , a , 16 );
}

void kuznyechik_decrypt( const uint8_t key[32] , const uint8_t in[16] , uint8_t out[16] )
{
	uint8_t rk[10][16];
	expand_key( key , rk );

	uint8_t a[16];
	memcpy( a , in , 16 );
	for( int i = 0; i < 16; i++ ) a[i] ^= rk[9][i];
	for( int r = 8; r >= 0; r-- )
	{
		L_inverse( a );
		S_inverse( a );
		for( int i = 0; i < 16; i++ ) a[i] ^= rk[r][i];
	}
	memcpy( out , a , 16 );
}

/* -------------------------------- Helpers ------------------------------- */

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

static void print_hex( const char *label , const uint8_t *b , size_t n )
{
	printf( "%s" , label );
	for( size_t i = 0; i < n; i++ ) printf( "%02x" , b[i] );
	printf( "\n" );
}

/* --------------------------------- Main --------------------------------- */

void cbc_encrypt( const uint8_t *key , const uint8_t *iv , const uint8_t *plaintext , size_t len , uint8_t *ciphertext )
{
	uint8_t block[16];
	uint8_t prev_iv[16];

	// Copy initial IV
	memcpy( prev_iv , iv , 16 );

	for( size_t i = 0; i < len; i += 16 )
	{
		// XOR current block with previous IV
		for( int j = 0; j < 16; j++ )
		{
			block[j] = plaintext[i + j] ^ prev_iv[j];
		}

		// Encrypt block
		kuznyechik_encrypt( key , block , ciphertext + i );

		// Save current ciphertext block as next IV
		memcpy( prev_iv , ciphertext + i , 16 );
	}
}

void cbc_decrypt( const uint8_t *key , const uint8_t *iv , const uint8_t *ciphertext , size_t len , uint8_t *plaintext )
{
	uint8_t block[16];
	uint8_t prev_iv[16];

	// Copy initial IV
	memcpy( prev_iv , iv , 16 );

	for( size_t i = 0; i < len; i += 16 )
	{
		// Decrypt block
		kuznyechik_decrypt( key , ciphertext + i , block );

		// XOR with previous IV
		for( int j = 0; j < 16; j++ )
		{
			plaintext[i + j] = block[j] ^ prev_iv[j];
		}

		// Save current ciphertext block as next IV
		memcpy( prev_iv , ciphertext + i , 16 );
	}
}

void Kuznyechik_encrypt( const uint8_t *key , const uint8_t *iv , const uint8_t *plaintext , size_t len , uint8_t *ciphertext , size_t *cipher_len )
{
	// Calculate required padding
	size_t padding_size = (16 - (len % 16)) % 16;
	size_t total_len = len + padding_size;

	// Allocate buffer for padded data
	uint8_t *padded_data = malloc( total_len );

	// Copy original data
	memcpy( padded_data , plaintext , len );

	// Apply PKCS#7 padding
	for( size_t i = len; i < total_len; i++ )
	{
		padded_data[i] = (uint8_t)padding_size;
	}

	// Encrypt padded data
	cbc_encrypt( key , iv , padded_data , total_len , ciphertext );

	// Set output length
	*cipher_len = total_len;

	free( padded_data );
}

void Kuznyechik_decrypt( const uint8_t *key , const uint8_t *iv , const uint8_t *ciphertext , size_t len , uint8_t *plaintext , size_t *plain_len )
{
	// Decrypt first
	cbc_decrypt( key , iv , ciphertext , len , plaintext );

	// Find padding byte
	uint8_t padding_byte = plaintext[len - 1];

	// Validate padding
	if( padding_byte > 16 || padding_byte > len )
	{
		// Invalid padding
		return;
	}

	// Check all padding bytes
	for( size_t i = 1; i <= padding_byte; i++ )
	{
		if( plaintext[len - i] != padding_byte )
		{
			// Invalid padding
			return;
		}
	}

	// Set original length
	*plain_len = len - padding_byte;
}

// Example usage
int Kuznyechik_main()
{
	// Key and IV must be 256 bits (32 bytes) and 128 bits (16 bytes) respectively
	uint8_t key[32] , pt[16] , expect[16];
	hex2bytes( "8899aabbccddeeff0011223344556677"
		"fedcba98765432100123456789abcdef" , key , 32 );
	hex2bytes( "1122334455667700ffeeddccbbaa9988" , pt , 16 );
	hex2bytes( "7f679d90bebc24305a468d42b9d4edcd" , expect , 16 );

	uint8_t iv[16] = { 2 };
	hex2bytes( "1122334455667700ffeeddccbbaa9988" , iv , 16 );

	const char *text = "Hello, this is a test message!";
	size_t len = strlen( text );

	// Allocate memory for ciphertext (must be multiple of 16 bytes)
	size_t cipher_len = (len + 15) & ~15;
	uint8_t *ciphertext = malloc( cipher_len );
	uint8_t *decrypted = malloc( cipher_len );

	// Encrypt
	cbc_encrypt( key , iv , (uint8_t *)text , len , ciphertext );

	// Decrypt
	cbc_decrypt( key , iv , ciphertext , cipher_len , decrypted );

	// Output results
	printf( "Original: %s\n" , text );
	printf( "Decrypted: %s\n" , decrypted );

	free( ciphertext );

	/* Build inverse S-box once. */
	for( int i = 0; i < 256; i++ ) Pi_inv[Pi[i]] = (uint8_t)i;

	/* GOST R 34.12-2015, Appendix A.1 / RFC 7801 test vector. */
	uint8_t ct[16] , back[16];
	kuznyechik_encrypt( key , pt , ct );
	kuznyechik_decrypt( key , ct , back );

	print_hex( "key        : " , key , 32 );
	print_hex( "plaintext  : " , pt , 16 );
	print_hex( "ciphertext : " , ct , 16 );
	print_hex( "expected   : " , expect , 16 );
	print_hex( "decrypted  : " , back , 16 );

	int enc_ok = memcmp( ct , expect , 16 ) == 0;
	int dec_ok = memcmp( back , pt , 16 ) == 0;

	printf( "\n[%s] encrypt matches known-answer vector\n" , enc_ok ? "PASS" : "FAIL" );
	printf( "[%s] decrypt roundtrip\n" , dec_ok ? "PASS" : "FAIL" );
	printf( "\n%s\n" , (enc_ok && dec_ok) ? "ALL TESTS PASSED" : "SOMETHING IS WRONG" );
	return (enc_ok && dec_ok) ? 0 : 1;
}