/**
 *  PROJECT Shangri-La Network
 *    @file trivium.c
 *   @brief Trivium APU implementation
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
 *	trivium_keystream.c ? Trivium source for the shared NIST SP 800-22 pipeline
 *
 *	Replaces the 8 inline test implementations in raw_keystream_tests.c.
 *	Trivium enters the framework as cipher index CIPHER_TRIVIUM (index 7, count_eval[10] has room):
 *
 *	- encrypt()      -> pure keystream. The plaintext is deliberately IGNORED:
 *	  the NIST column evaluates the generator itself, exactly as eSTREAM evaluated Trivium. 
 *		(XOR with random plaintext would MASK keystream bias ? C = P ^ K is uniform whenever P is uniform, so "encrypt random data" is a weaker test than raw keystream.)
 *  - rand_encrypt() -> real XOR with keystream: corpus mode validates the full encryption path on real content, same as every other cipher in the corpus run.
 *
 *	Trivium-specific requirements handled here:
 *	  - fresh key + IV per call (no sequence reuse, no single-seed slicing)
 *	  - 1152-bit warm-up discarded (spec: 4 x 288 clocks before sampling)
 *--------------------------------------------------------------------------*/
#include "benchmark.h"

#define TRIVIUM_SEED_BYTES	40		/* same 5 x uint64_t layout as raw_keystream_tests.c */
#define TRIVIUM_WARMUP_BITS	1152	/* spec: 4 x 288 clocks */
#define TRIVIUM_CHUNK_BYTES	4096

 /*
  *	Fill out[0..out_len) with raw Trivium keystream. Fresh (key, IV) per call; the initialization constant is re-asserted after randomization so it is never overwritten by key material.
  */
static bool trivium_fill_keystream( uint8_t *const out , const size_t out_len )
{
	uint64_t seed[5] = { 0 };
	fill_random( (uint8_t *)seed , sizeof( seed ) );
	/**
	 *  Re-assert s286 = s287 = s288 = 1 at the same bit positions the raw file used.
	 *  NOTE: verify this layout against trvm_write() once ? if the driver sets the constants internally, the |= is simply redundant.
	 */
	seed[2] |= 0x7ULL << 49;

	TRIVIUM_HANDLE tr = trvm_open();
	if( tr == NULL )
		return false;
	trvm_write( tr , seed );
	trvm_flush( tr , TRIVIUM_WARMUP_BITS );

	size_t off = 0;
	while( off < out_len )
	{
		size_t chunk = out_len - off;
		if( chunk > TRIVIUM_CHUNK_BYTES )
			chunk = TRIVIUM_CHUNK_BYTES;
		trvm_read( tr , chunk * 8 , out + off );
		off += chunk;
	}
	trvm_close( &tr );
	return true;
}

/*
 *  encrypt()-compatible entry: NIST mode ? output IS the keystream.
 *  Buffer size comes in *out_len (num_bytes + 256, "the slack" stream ciphers read); the framework's encode() unpacks MSB-first itself.
 */
void trivium_encrypt_keystream( const uint8_t *const in , const size_t in_len ,uint8_t *const out , size_t *const out_len )
{
	(void)in;								/* plaintext deliberately ignored */
	(void)in_len;
	trivium_fill_keystream( out , *out_len );
}

/*
 *  rand_encrypt()-compatible entry: corpus mode ? real encryption.
 */
void trivium_rand_encrypt( const uint8_t *const in , const size_t in_len ,uint8_t *const out , size_t *const out_len )
{
	uint8_t *ks = (uint8_t *)malloc( in_len );
	if( ks == NULL )
	{
		*out_len = 0;
		return;
	}
	trivium_fill_keystream( ks , in_len );
	for( size_t i = 0 ; i < in_len ; i++ )
		out[i] = in[i] ^ ks[i];
	*out_len = in_len;
	free( ks );
}

/*
 *	Cross-validation dump for the reference NIST assess program.
 *	20 independent sequences x 1,000,000 bits, FRESH (key, IV) each.
 *  Fixed vs raw_keystream_tests.c: sequences are no longer slices of one continuous 2.5 MB stream ? every bitstream is independently initialized, as SP 800-22 expects.
 */
#define NIST_ASSESS_BITSTREAMS	20
#define NIST_ASSESS_BITS		1000000

bool trivium_assess_dump( void )
{
	const size_t seq_bytes = NIST_ASSESS_BITS / 8;
	uint8_t *buf = (uint8_t *)malloc( seq_bytes );
	if( buf == NULL )
		return false;

	FILE *fp = fopen( "trivium_keystream.bin" , "wb" );
	if( fp == NULL )
	{
		free( buf );
		trace_fmt( "ERROR: cannot open trivium_keystream.bin\n" );
		return false;
	}

	for( int s = 0 ; s < NIST_ASSESS_BITSTREAMS ; s++ )
	{
		trivium_fill_keystream( buf , seq_bytes );
		fwrite( buf , 1 , seq_bytes , fp );
	}
	fclose( fp );
	free( buf );

	trace_fmt( "Wrote %d x %d bits (fresh key+IV per sequence) to trivium_keystream.bin\n" ,
		NIST_ASSESS_BITSTREAMS , NIST_ASSESS_BITS );
	trace_fmt( "Run: assess 1000000 -> [0] Input File -> trivium_keystream.bin -> 20 bitstreams\n" );
	return true;
}
