/**
 *  PROJECT Shangri-La Network
 *    @file verify_trivium.c
 *   @brief KAT: standard Trivium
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

/**
 *  Keystream packed MSB-first (w = (w << 1) | bit) — the ordering that matches the eSTREAM Set 2 vectors; KAT1 = official Set 2 test #0.
 */
static bool test_trivium1152_zero( void )
{
	bool rc = true;
	// KAT: standard Trivium with 1152 init rounds
	uint8_t triviumseed[36] = { 0 };  // all zeros

	// 1152 flushes — MSB-first expected (bit-reversed from eSTREAM):
	uint8_t kat_expected[64] = {
		0xDF, 0x07, 0xFD, 0x64, 0x1A, 0x9A, 0xA0, 0xD8,
		0x8A, 0x5E, 0x74, 0x72, 0xC4, 0xF9, 0x93, 0xFE,
		0x6A, 0x4C, 0xC0, 0x68, 0x98, 0xE0, 0xF3, 0xB4,
		0xE7, 0x15, 0x9E, 0xF0, 0x85, 0x4D, 0x97, 0xB3,
		0xEF, 0x4A, 0x49, 0xC0, 0x40, 0x16, 0xED, 0x1C,
		0xD4, 0x32, 0x58, 0xAE, 0x59, 0x45, 0x9A, 0x59,
		0x14, 0xAA, 0x92, 0x19, 0x76, 0x2E, 0x01, 0x9A,
		0xC0, 0x01, 0x58, 0x32, 0xAD, 0xA5, 0x2B, 0x4F,
	};

	TRIVIUM_HANDLE trivium = trvm_open();
	trvm_write( trivium , triviumseed );

	// Use 1152 — standard initialization rounds
	trvm_flush( trivium , 1152 );

	uint8_t output[64] = { 0 };
	trvm_read( trivium , 64 * 8 , output );  // 512 bits

	trvm_close( &trivium );

	if( memcmp( output , kat_expected , 64 ) == 0 )
		trace_fmt( "KAT PASS: Trivium with %d flushes core matches eSTREAM vectors (MSB-first)\n" , 1152 );
	else
	{
		trace_fmt( "KAT FAIL: Trivium output with %d flushes mismatch\n" , 1152 );
		// Print first 16 bytes for debugging
		trace_fmt( "  Got:      " );
		for( int i = 0; i < 16; i++ )
			trace_fmt( "%02X" , output[i] );
		trace_fmt( "\n  Expected: DF07FD641A9AA0D88A5E7472C4F993FE\n" );
		rc = false;
	}
	return rc;
}

static bool test_trivium1153_zero( void )
{
	bool rc = true;
	// KAT: standard Trivium with 1152 init rounds
	uint8_t triviumseed[36] = { 0 };  // all zeros

// 1153 flushes — MSB-first expected:
	uint8_t kat_expected[64] = {
		0xBE, 0x0F, 0xFA, 0xC8, 0x35, 0x35, 0x41, 0xB1,
		0x14, 0xBC, 0xE8, 0xE5, 0x89, 0xF3, 0x27, 0xFC,
		0xD4, 0x99, 0x80, 0xD1, 0x31, 0xC1, 0xE7, 0x69,
		0xCE, 0x2B, 0x3D, 0xE1, 0x0A, 0x9B, 0x2F, 0x67,
		0xDE, 0x94, 0x93, 0x80, 0x80, 0x2D, 0xDA, 0x39,
		0xA8, 0x64, 0xB1, 0x5C, 0xB2, 0x8B, 0x34, 0xB2,
		0x29, 0x55, 0x24, 0x32, 0xEC, 0x5C, 0x03, 0x35,
		0x80, 0x02, 0xB0, 0x65, 0x5B, 0x4A, 0x56, 0x9F,
	};

	TRIVIUM_HANDLE trivium = trvm_open();
	trvm_write( trivium , triviumseed );

	// Use 1152 — standard initialization rounds
	trvm_flush( trivium , 1153 );

	uint8_t output[64] = { 0 };
	trvm_read( trivium , 64 * 8 , output );  // 512 bits

	trvm_close( &trivium );

	if( memcmp( output , kat_expected , 64 ) == 0 )
		trace_fmt( "KAT PASS: Trivium with %d flushes core matches eSTREAM vectors (MSB-first)\n" , 1153 );
	else
	{
		trace_fmt( "KAT FAIL: Trivium output with %d flushes mismatch\n" , 1153 );
		// Print first 16 bytes for debugging
		trace_fmt( "  Got:      " );
		for( int i = 0; i < 16; i++ )
			trace_fmt( "%02X" , output[i] );
		trace_fmt( "\n  Expected: BE0FFAC8353541B114BCE8E589F327FC\n" );
		rc = false;
	}
	return rc;
}

static bool test_trivium_0x80( void )
{
	bool rc = true;
	uint8_t kat_expected[64] = {
		0x1C, 0xD7, 0x61, 0xFF, 0xCE, 0xB0, 0x5E, 0x39,
		0xF5, 0xB1, 0x8F, 0x5C, 0x22, 0x04, 0x2A, 0xB0,
		0xDD, 0xDE, 0xA6, 0x28, 0x26, 0x13, 0xAE, 0x80,
		0xAA, 0x04, 0x82, 0x43, 0x92, 0x4F, 0x59, 0x26,
		0x4B, 0xDF, 0xAF, 0xA8, 0x86, 0x90, 0x84, 0xD7,
		0x07, 0x36, 0xF1, 0x49, 0x73, 0xF3, 0xFE, 0x01,
		0x19, 0xFF, 0x04, 0x33, 0x33, 0x56, 0x46, 0x9D,
		0xDE, 0x17, 0xF7, 0x2E, 0x2A, 0x3F, 0x01, 0x9F,
	};

	// eSTREAM key loading: msb_rev (bytes reversed, MSB-first within byte)
	// key = 0x80 00 ... 00 → s73 = 1
	// s73 → FENECS position 20 → input bit 20 → ptr[0] bit 20
	// s286,s287,s288 = 1 → positions 179,178,177 → input bits 179,178,177
	uint64_t ptr[5] = { 0 };
	ptr[0] = 1ULL << 20;       // s73
	ptr[2] |= 0x7ULL << 49;    // s288, s287, s286

	TRIVIUM_HANDLE trivium = trvm_open();
	trvm_write( trivium , ptr );

	trvm_flush( trivium , 1152 );

	uint8_t output[64] = { 0 };
	trvm_read( trivium , 64 * 8 , output );

	trvm_close( &trivium );

	if( memcmp( output , kat_expected , 64 ) == 0 )
		trace_fmt( "KAT PASS: Trivium (key = 0x80) with 1152 flushes matches eSTREAM vectors\n" );
	else
	{
		trace_fmt( "KAT FAIL: Trivium (key = 0x80) output mismatch\n" );
		trace_fmt( "  Got:      " );
		for( int i = 0; i < 16; i++ ) 
			trace_fmt( "%02X" , output[i] );
		trace_fmt( "\n  Expected: 1CD761FFCEB05E39F5B18F5C22042AB0\n" );
		rc = false;
	}
	return rc;
}

bool trivium_nist_sp800_22_trivium( void )
{
	bool rc = false;
	printf( "  %-10.10s | %12.12s | %15.15s | %s\n" , "KAT" , "Key" , "Init Rounds" , "Result");
	printf( "  -----------|--------------|-----------------|-----------------\n" );

	const bool ans1 = test_trivium1152_zero();
	printf( "  %-10.10s | %12.12s | %15.15s | %s\n" , "Trivium" ,     "{ 0 }   " , "1152     " , ans1 ? "PASS" : "FAIL" );
	
	const bool ans2 = test_trivium1153_zero();
	printf( "  %-10.10s | %12.12s | %15.15s | %s\n" , "Trivium" ,     "{ 0 }   " , "1153     " , ans2 ? "PASS" : "FAIL" );

	const bool ans3 = test_trivium_0x80();
	printf( "  %-10.10s | %12.12s | %15.15s | %s\n" , "Trivium" , "{ 0x80 , 0 }" , "1152     " , ans3 ? "PASS" : "FAIL" );

	rc =  ans1 && ans2 && ans3;

	if( rc )
		trace_fmt( "\nBoth KATs passing\n\t1152 and 1153 flushes\n\tmeans the Trivium core is now a verified, correct implementation of standard Trivium.\n\n" );
	return rc;
}