/**
 *  PROJECT Shangri-La Network
 *    @file prng.c
 *   @brief Pseudorandom Number Generator interface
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

//	================================================================================================================== RANDOM GENERATORS
static uint64_t prng_state = 0;

	void prng_seed( uint64_t seed )
	{
		prng_state = seed ? seed : 0x9E3779B97F4A7C15ULL;
	}

	uint32_t prng_next()
	{
		if( prng_state == 0 )
			secure_seed( 0 );

		uint64_t x = prng_state;
		x ^= x >> 12;
		x ^= x << 25;
		x ^= x >> 27;
		x *= 0x2545F4914F6CDD1DULL; // Additional multiplication
		prng_state = x;
		return (uint32_t)(x * 0x2545F4914F6CDD1DULL);
	}
	void secure_seed()
	{
#ifdef _WIN32
		HCRYPTPROV hProv;
		if( !CryptAcquireContext( &hProv , NULL , NULL , PROV_RSA_FULL , CRYPT_VERIFYCONTEXT ) )
		{
			fprintf( stderr , "Failed to acquire crypto context\n" );
			return;
		}

		uint64_t seed;
		if( !CryptGenRandom( hProv , sizeof( seed ) , (BYTE *)&seed ) )
		{
			fprintf( stderr , "Failed to generate random seed\n" );
		}
		CryptReleaseContext( hProv , 0 );

		prng_state = seed;

#else
		uint64_t seed;

		// Try getrandom first (Linux/BSD)
		if( getrandom( &seed , sizeof( seed ) , 0 ) != sizeof( seed ) )
		{
			// Fallback to /dev/urandom
			int fd = open( "/dev/urandom" , O_RDONLY );
			if( fd == -1 )
			{
				fprintf( stderr , "Failed to open /dev/urandom\n" );
				return;
			}
			if( read( fd , &seed , sizeof( seed ) ) != sizeof( seed ) )
			{
				fprintf( stderr , "Failed to read from /dev/urandom\n" );
			}
			close( fd );
		}

		prng_state = seed;
#endif
	}
	
//	================================================================================================================== RANDOM BIT STREAM
	void fill_random( uint8_t *buf , size_t len )
	{
#ifdef _WIN32
		HCRYPTPROV hProv;
		if( !CryptAcquireContext( &hProv , NULL , NULL , PROV_RSA_FULL , CRYPT_VERIFYCONTEXT ) )
		{
			for( size_t i = 0; i < len; i++ )
				buf[i] = (uint8_t)(prng_next() & 0xFF);
		}
		else if( !CryptGenRandom( hProv , (DWORD)len , (BYTE *)buf ) )
		{
			for( size_t i = 0; i < len; i++ )
				buf[i] = (uint8_t)(prng_next() & 0xFF);
		}
		CryptReleaseContext( hProv , 0 );

#else
		// Try getrandom first
		if( getrandom( buf , len , 0 ) != len )
		{
			// Fallback to /dev/urandom
			int fd = open( "/dev/urandom" , O_RDONLY );
			if( fd == -1 )
			{
				for( size_t i = 0; i < len; i++ )
					buf[i] = (uint8_t)(prng_next() & 0xFF);
			}
			else
			{
				ssize_t bytes_read = 0;
				while( bytes_read < (ssize_t)len )
				{
					ssize_t n = read( fd , buf + bytes_read , len - bytes_read );
					if( n <= 0 )
					{
						fprintf( stderr , "Failed to read from /dev/urandom\n" );
						break;
					}
					bytes_read += n;
				}
				close( fd );
			}
		}
#endif
	}
//	================================================================================================================== HUMAN TEXT STREAM
// Realistic ASCII frequency distribution (based on English language usage)
static double ascii_freq[256] = { 0.0 };

static inline void initialize_symbol_frequencies( void )
{
	// Zero out everything first
	for( int i = 0; i < 256; i++ )
		ascii_freq[i] = 0.0;

	// Control characters: tiny but non‑zero for realism
	ascii_freq[9] = 0.005;  // TAB
	ascii_freq[10] = 0.01;   // LF
	ascii_freq[13] = 0.005;  // CR

	// SPACE: the most frequent single character in English text
	ascii_freq[32] = 0.175;  // ~17.5%

	// Common punctuation (conversational style)
	ascii_freq[44] = 0.012;  // ,
	ascii_freq[46] = 0.008;  // .
	ascii_freq[33] = 0.003;  // !
	ascii_freq[63] = 0.004;  // ?
	ascii_freq[58] = 0.002;  // :
	ascii_freq[59] = 0.002;  // ;
	ascii_freq[39] = 0.003;  // '
	ascii_freq[34] = 0.002;  // "

	// Digits (small but present in casual text)
	for( int i = 48; i <= 57; i++ )
		ascii_freq[i] = 0.0025;

	// Lowercase letter frequencies (approx. standard English corpus stats)
	ascii_freq[97] = 0.082;  // a
	ascii_freq[98] = 0.015;  // b
	ascii_freq[99] = 0.028;  // c
	ascii_freq[100] = 0.043; // d
	ascii_freq[101] = 0.127; // e
	ascii_freq[102] = 0.022; // f
	ascii_freq[103] = 0.020; // g
	ascii_freq[104] = 0.061; // h
	ascii_freq[105] = 0.070; // i
	ascii_freq[106] = 0.002; // j
	ascii_freq[107] = 0.008; // k
	ascii_freq[108] = 0.040; // l
	ascii_freq[109] = 0.024; // m
	ascii_freq[110] = 0.067; // n
	ascii_freq[111] = 0.075; // o
	ascii_freq[112] = 0.019; // p
	ascii_freq[113] = 0.001; // q
	ascii_freq[114] = 0.060; // r
	ascii_freq[115] = 0.063; // s
	ascii_freq[116] = 0.091; // t
	ascii_freq[117] = 0.028; // u
	ascii_freq[118] = 0.010; // v
	ascii_freq[119] = 0.023; // w
	ascii_freq[120] = 0.002; // x
	ascii_freq[121] = 0.020; // y
	ascii_freq[122] = 0.001; // z

	// Uppercase: make them rare (typical in casual conversation)
	const double upper_scale = 0.03;  // 3% of lowercase frequency
	for( int i = 65; i <= 90; i++ )
	{
		int lower = i + 32;
		if( lower >= 97 && lower <= 122 )
			ascii_freq[i] = ascii_freq[lower] * upper_scale;
	}

	// Extended ASCII / rare symbols: minimal presence
	for( int i = 128; i < 256; i++ )
		ascii_freq[i] = 0.0002;
}

// Call this once before generating text if you want to apply lambda
static void _prepare_scaled_frequencies( double lambda )
{
	if( ascii_freq[32] == 0.0 )
		initialize_symbol_frequencies();

	static double scaled_freq[256];
	double total = 0.0;

	for( int i = 0; i < 256; i++ )
	{
		if( ascii_freq[i] > 0.0 && lambda > 0.0 )
			scaled_freq[i] = pow( ascii_freq[i] , lambda );
		else
			scaled_freq[i] = ascii_freq[i];
		total += scaled_freq[i];
	}

	// Optionally, copy back into ascii_freq or use scaled_freq directly in the generator
	for( int i = 0; i < 256; i++ )
		ascii_freq[i] = scaled_freq[i] / total;  // normalize
}

// Function to generate random text using negative exponential distribution 1.0
//	lambda = 1.0: original distribution( realistic English ).
//	lambda > 1.0: makes common characters even more dominant( sharper peaks ).
//	0 < lambda < 1.0 : flattens the distribution , moving toward more uniformity.
static void generate_random_text( char *const msg_buffer , const size_t msg_size , const double lambda )
{
	(void)lambda;  // lambda intentionally unused here; see note below

	if( ascii_freq[32] == 0.0 )
		_prepare_scaled_frequencies( lambda );

	double total_freq = 0.0;
	for( int i = 0; i < 256; i++ )
		total_freq += ascii_freq[i];

	for( size_t i = 0; i < msg_size-1; i++ )
	{
		// One uniform random value per character
		double r = ((double)prng_next() / UINT32_MAX) * total_freq;
		double sum = 0.0;

		int j;
		for( j = 0; j < 256; j++ )
		{
			sum += ascii_freq[j];
			if( r < sum )
				break;
		}
		msg_buffer[i] = (char)j;
	}

	msg_buffer[msg_size-1] = '\0';
}
//	================================================================================================================== BITSTREAM GENERATION
static inline size_t count_ones( const uint8_t *const text , const size_t num_bytes )
{
	size_t ones = 0;
	for( size_t bi = 0; bi < num_bytes; bi++ )
	{
		uint8_t b = text[bi];
		ones += (b & 1) + ((b >> 1) & 1) + ((b >> 2) & 1) + ((b >> 3) & 1) +
			((b >> 4) & 1) + ((b >> 5) & 1) + ((b >> 6) & 1) + ((b >> 7) & 1);
	}
	return ones;
}

bool generate_balanced_input( uint8_t *text , size_t num_bytes )
{
	double ratio = 0.0;
		do
		{
			generate_random_text( text , num_bytes , 1.0 );
			//	fill_random( text , num_bytes );
			const size_t ones = count_ones( text , num_bytes );
			ratio = (100.0 * ones) / (num_bytes * 8);
		} while( ratio < 45 || ratio > 55 );

	return true;
}

