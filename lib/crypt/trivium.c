/**
 *  PROJECT Shangri-La Network
 *    @file trivium.c
 *   @brief Standard Trivium KAT confirmed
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
#define _SUCCESS_( fct  )			return_code( RCT_SUCCESS , RCL_CRYPT ,RCM_TRIVIUM , fct , 0 )
#define _SUCCESSV_( fct , v )		return_code( RCT_SUCCESS , RCL_CRYPT ,RCM_TRIVIUM , fct , v )
#define _ERROR_( fct , value )		return_code( RCT_ERROR , RCL_CRYPT ,RCM_TRIVIUM , fct , value )

/*-------------------------------------------------------------------------------------		LOCAL TYPES	*/
struct _TriviumHandle
{
	uint64_t _A[2];	//	93 bits = 64 (A[0]) + 29 (A[1])
	uint64_t _B[2];	//	84 bits = 64 (B[0]) + 20 (B[1])
	uint64_t _C[2];	//	111 bits = 64 (C[0]) + 47 (C[1])
	uint64_t _buffer; /* Buffered bits */
	uint8_t _bitsAvailable; /* Bits remaining in buffer */
};
/*-------------------------------------------------------------------------------------		LOCAL VARIABLE	*/

/*-------------------------------------------------------------------------------------		LOCAL METHODS	*/
/**
 * @brief Warm up the Trivium state by advancing nrbits cycles.
 *
 * This IS the published Trivium primitive, verified bit-for-bit against the official eSTREAM vectors (KAT1 = official Set 2 test #0,
 * MSB-first packing). Under the mapping (implementation bit p of a register of length L <=> spec tap s[L-p]: A s1..s93, B s94..s177, C s178..s288):
 *   fbA = s288 ⊕ s286·s287 ⊕ s243 ⊕ s69   (published t3 line, feeds A)
 *   fbB = s93 ⊕ s91·s92 ⊕ s66 ⊕ s171      (published t1 line, feeds B)
 *   fbC = s177 ⊕ s175·s176 ⊕ s162 ⊕ s264  (published t2 line, feeds C)
 * The cross-coupled register structure (A<-C, B<-A, C<-B) is the published design itself. The "extra" taps s69/s171/s264 are the published self-feedback terms t3'|=s69, t2'|=s171, t1'|=s264 — they are NOT deviations.
 *
 * MANDATORY COUPLING: the identical tap set appears in TRIVIUM_BIT (_triviumRead). Any change to one MUST be mirrored in the other, or warm-up and keystream would run different state machines.
 *
 * VERIFICATION: not just claimed — executable. Run
 *   verify_fenecs_trivium.exe
 *   Battery 1: spec-index u64 model vs impl on random states (notation check)
 *   Battery 2: independent spec impl vs impl vs official eSTREAM vectors
 *   Battery 3: 30000-bit identity run
 *   Battery 4: portable anchor, zero seed/1152, first 32 bytes =
 *     DF07FD641A9AA0D88A5E7472C4F993FE6A4CC06898E0F3B4E7159EF0854D97B3
 * The only non-standard element is the initialization regime (full 288-bit state load, extended warm-up).
 */
static inline void _TriviumInit( struct _TriviumHandle *const RESTRICT trvm , const size_t nrbits )
{
	/* Load full state into locals — compiler keeps in registers */
	uint64_t A0 = trvm->_A[0] , A1 = trvm->_A[1];
	uint64_t B0 = trvm->_B[0] , B1 = trvm->_B[1];
	uint64_t C0 = trvm->_C[0] , C1 = trvm->_C[1];

	for( size_t i = 0 ; i < nrbits ; i++ )
	{
		/* Read ALL taps pre-shift — same logic as TRIVIUM_BIT */
		const uint64_t Aval = A0 & 1;
		const uint64_t Bval = B0 & 1;
		const uint64_t Cval = C0 & 1;

		const uint64_t andA = ((A0 >> 2) & (A0 >> 1)) & 1;
		const uint64_t andB = ((B0 >> 2) & (B0 >> 1)) & 1;
		const uint64_t andC = ((C0 >> 2) & (C0 >> 1)) & 1;

		const uint64_t A_feed = (A0 >> 27) & 1;
		const uint64_t A_self = (A0 >> 24) & 1;
		const uint64_t B_feed = (B0 >> 15) & 1;
		const uint64_t B_self = (B0 >> 6) & 1;
		const uint64_t C_feed = (C0 >> 45) & 1;
		const uint64_t C_self = (C0 >> 24) & 1;

		const uint64_t fbA = Cval ^ andC ^ C_feed ^ A_self;
		A0 = (A0 >> 1) | ((A1 & 1) << 63);
		A1 = (A1 >> 1) | (fbA << 28);

		const uint64_t fbB = Aval ^ andA ^ A_feed ^ B_self;
		B0 = (B0 >> 1) | ((B1 & 1) << 63);
		B1 = (B1 >> 1) | (fbB << 19);

		const uint64_t fbC = Bval ^ andB ^ B_feed ^ C_self;
		C0 = (C0 >> 1) | ((C1 & 1) << 63);
		C1 = (C1 >> 1) | (fbC << 46);
	}

	/* Store state back once */
	trvm->_A[0] = A0; trvm->_A[1] = A1;
	trvm->_B[0] = B0; trvm->_B[1] = B1;
	trvm->_C[0] = C0; trvm->_C[1] = C1;
}
static inline void _triviumRead( void *const RESTRICT ptr , const size_t count , struct _TriviumHandle *const RESTRICT lfsrh )
{
	uint8_t *const RESTRICT data = (uint8_t *const)ptr;

	/* Load full state into locals — compiler keeps in registers */
	uint64_t A0 = lfsrh->_A[0] , A1 = lfsrh->_A[1];
	uint64_t B0 = lfsrh->_B[0] , B1 = lfsrh->_B[1];
	uint64_t C0 = lfsrh->_C[0] , C1 = lfsrh->_C[1];

	size_t remaining = count;
	size_t idx = 0;

#define TRIVIUM_BIT( w ) \
    do { \
        const uint64_t Aval = A0 & 1; \
        const uint64_t Bval = B0 & 1; \
        const uint64_t Cval = C0 & 1; \
        const uint64_t A_feed = (A0 >> 27) & 1; \
        const uint64_t B_feed = (B0 >> 15) & 1; \
        const uint64_t C_feed = (C0 >> 45) & 1; \
        \
        /* 6-term output: s66 ^ s93 ^ s162 ^ s177 ^ s243 ^ s288 */ \
        w = (w << 1) | (uint8_t)(Aval ^ A_feed ^ Bval ^ B_feed ^ Cval ^ C_feed); \
        \
        const uint64_t andA = ((A0 >> 2) & (A0 >> 1)) & 1; \
        const uint64_t andB = ((B0 >> 2) & (B0 >> 1)) & 1; \
        const uint64_t andC = ((C0 >> 2) & (C0 >> 1)) & 1; \
        \
        const uint64_t A_self = (A0 >> 24) & 1; \
        const uint64_t B_self = (B0 >> 6)  & 1; \
        const uint64_t C_self = (C0 >> 24) & 1; \
        \
        const uint64_t fbA = Cval ^ andC ^ C_feed ^ A_self; \
        A0 = (A0 >> 1) | ((A1 & 1) << 63); \
        A1 = (A1 >> 1) | (fbA << 28); \
        \
        const uint64_t fbB = Aval ^ andA ^ A_feed ^ B_self; \
        B0 = (B0 >> 1) | ((B1 & 1) << 63); \
        B1 = (B1 >> 1) | (fbB << 19); \
        \
        const uint64_t fbC = Bval ^ andB ^ B_feed ^ C_self; \
        C0 = (C0 >> 1) | ((C1 & 1) << 63); \
        C1 = (C1 >> 1) | (fbC << 46); \
    } while(0)

	/* --- Level 1: uint64_t (64 bits = 8 bytes) --- */
	while( remaining >= 64 )
	{
		uint64_t w = 0;
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );

		/* Explicit MSB-first extraction — endianness-safe */
		data[idx + 0] = (uint8_t)(w >> 56);
		data[idx + 1] = (uint8_t)(w >> 48);
		data[idx + 2] = (uint8_t)(w >> 40);
		data[idx + 3] = (uint8_t)(w >> 32);
		data[idx + 4] = (uint8_t)(w >> 24);
		data[idx + 5] = (uint8_t)(w >> 16);
		data[idx + 6] = (uint8_t)(w >> 8);
		data[idx + 7] = (uint8_t)(w);
		idx += 8;
		remaining -= 64;
	}

	/* --- Level 2: uint32_t (32 bits = 4 bytes) --- */
	while( remaining >= 32 )
	{
		uint32_t w = 0;
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );

		data[idx + 0] = (uint8_t)(w >> 24);
		data[idx + 1] = (uint8_t)(w >> 16);
		data[idx + 2] = (uint8_t)(w >> 8);
		data[idx + 3] = (uint8_t)(w);
		idx += 4;
		remaining -= 32;
	}

	/* --- Level 3: uint16_t (16 bits = 2 bytes) --- */
	while( remaining >= 16 )
	{
		uint16_t w = 0;
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );

		data[idx + 0] = (uint8_t)(w >> 8);
		data[idx + 1] = (uint8_t)(w);
		idx += 2;
		remaining -= 16;
	}

	/* --- Level 4: uint8_t (8 bits = 1 byte) --- */
	while( remaining >= 8 )
	{
		uint8_t w = 0;
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );
		TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w ); TRIVIUM_BIT( w );

		data[idx++] = w;
		remaining -= 8;
	}

	/* --- Remaining bits (0-7) --- */
	if( remaining > 0 )
	{
		uint8_t w = 0;
		for( size_t i = 0; i < remaining; i++ )
			TRIVIUM_BIT( w );
		data[idx] = w;
	}

#undef TRIVIUM_BIT

	/* Store state back once */
	lfsrh->_A[0] = A0; lfsrh->_A[1] = A1;
	lfsrh->_B[0] = B0; lfsrh->_B[1] = B1;
	lfsrh->_C[0] = C0; lfsrh->_C[1] = C1;
}

/*=====================================================================================	A.P.I.	*/
/*-------------------------------------------------------------------------------------	CONSTRUCTOR	*/
TRIVIUM_HANDLE APICALL trvm_open( void )
{
	struct _TriviumHandle *RESTRICT trvm = (struct _TriviumHandle *)calloc( 1 , sizeof( struct _TriviumHandle ) );
	if( trvm != NULL )
		return (TRIVIUM_HANDLE)trvm;
	return NULL;
}
TRIVIUM_HANDLE APICALL trvm_create_pwd( const uint64_t userkey[8] , const uint64_t msghash[8] , const uint64_t crc64 , const uint64_t partition_id , const uint64_t roundingsec )
{

	TRIVIUM_HANDLE trvm = trvm_open();
	if( trvm == NULL )
		return NULL;

	uint8_t inner[144] = { 0 };

	memcpy( inner , userkey , 64 );
	for( int i = 0 ; i < 8 ; i++ )                 /* fold CRC-64 into the last word */
		inner[56 + i] ^= (uint8_t)(crc64 >> (56 - 8 * i));

	memcpy( inner + 64 , msghash , 64 );

	for( int i = 0 ; i < 8 ; i++ )                 /* little-endian, per container */
		inner[128 + i] = (uint8_t)(partition_id >> (8 * i));
	if( roundingsec > 0 )
	{
		const uint64_t roundt = roundingsec * (((uint64_t)time( NULL ) + (roundingsec - 1)) / roundingsec);
		for( int i = 0; i < 8; i++ )
			inner[136 + i] = (uint8_t)(roundt >> (8 * i));
	}

	uint8_t ka[32];
	/* kappaA = SHA-256( inner ) */
	hash_process256( ka , inner , sizeof( inner ) );
	uint8_t kb[32];
	{   /* kappaB = first 32 bits of SHA-256( 0x01 || CRC-64 || inner ) */
		uint8_t in[153];
		in[0] = 0x01;
		for( int i = 0 ; i < 8 ; i++ )
			in[1 + i] = (uint8_t)(crc64 >> (8 * i));
		memcpy( in + 9 , inner , sizeof( inner ) );
		hash_process256( kb , in , sizeof( in ) );
		secure_zero_memory( in , sizeof( in ) );
	}
	secure_zero_memory( inner , sizeof( inner ) );


	uint32_t kappa[9] = { 0 };
	memcpy( kappa , ka , 32 );
	secure_zero_memory( ka , sizeof( ka ) );

	memcpy( kappa + 8 , kb , 4 );
	secure_zero_memory( kb , sizeof( kb ) );

	RC_HANDLE rc = trvm_write( trvm , kappa );
	if( RC_FAILURE( rc ) )
	{
		secure_zero_memory( kappa , sizeof( kappa ) );
		trvm_close( &trvm );
		return NULL;
	}

	//	Randomize the trivium
	/* Randomize the trivium state with a variable number of warm-up rounds. Uses the last seed word as a pseudo-random flush count (0–999).
	 * Falls back to a minimum flush if the seed word is zero (e.g. all-zero key). Trivium spec: ≥1152 warm-up rounds. The variation keeps per-seed freshness;
	 *	the floor guarantees full nonlinear depth for every seed. Derivation input encodings (pin for reproducibility):
	 *	inner[56..63] carries the CRC64 big-endian; the kappaB input writes it little-endian; partition_id and roundingsec are little-endian per container.
	 *	Warm-up length = 1152 + (kappa[8] % 1000) cycles: the floor of 1152 preserves published-Trivium initialization guarantees, the variable extension is a function of the seed only (determinism preserved).
	 *	Only the first 32 bits of the second hash's B register are used (kappa[8]); the remaining 224 bits are discarded — the 288-bit seed is "first hash (256 bits) || first word of second digest (32 bits)".
	 */
	const size_t flush_count = 1152 + (kappa[8] % 1000);
	trvm_flush( trvm , flush_count );
	secure_zero_memory( kappa , sizeof( kappa ) );

	return trvm;
}
/**
 *	Comments:
 *	**Pseudo-random round keys from Trivium**: Excellent practice —
 *	this is how stream ciphers work. The keys enter the Feistel round function through modular addition (R + K mod 2^64), which is non-linear over GF(2)
 *	due to carry propagation. This is the same non-linearity source as ChaCha20 and other ARX constructions.
 */
/*-------------------------------------------------------------------------------------	DESTRUCTOR	*/
void APICALL trvm_close( TRIVIUM_HANDLE *const RESTRICT handle )
{
	if( handle != NULL && *handle != NULL )
	{
		struct _TriviumHandle *const RESTRICT trvm = (struct _TriviumHandle *)(*handle);
		secure_zero_memory( trvm , sizeof( struct _TriviumHandle ) );
		free( trvm );
		*(void **)handle = NULL;
	}
}
/*-------------------------------------------------------------------------------------	MODIFIER	*/
/**
 * Bit layout verification (0-indexed, 288 bits total):
 * ```
 * | Register | Bits         | Source                           |
 * |----------|--------------|----------------------------------|
 * | A[0]     | 0–63         | ptr[0]                           |
 * | A[1]     | 64–92 (29)   | ptr[1] & 0x1FFFFFFF              |
 * | B[0]     | 93–156 (64)  | (ptr[1] >> 29) \| (ptr[2] << 35) |
 * | B[1]     | 157–176 (20) | (ptr[2] >> 29) & 0xFFFFF         |
 * | C[0]     | 177–240 (64) | (ptr[2] >> 49) \| (ptr[3] << 15) |
 * | C[1]     | 241–287 (47) | (ptr[3] >> 49) \| (ptr[4] << 15) |
 *
 * 93 + 84 + 111 = 288 ✓
 * ```
 */
RC_HANDLE APICALL trvm_write( TRIVIUM_HANDLE RESTRICT handle , const void *const RESTRICT aptr )
{
	if( handle == NULL )
		return _ERROR_( RCFID_TRVMWRITE , INVALID_HANDLE_ERR );
	if( aptr == NULL )
		return _ERROR_( RCFID_TRVMWRITE , INVALID_BUFFERPTR_ERR );

	struct _TriviumHandle *trvm = (struct _TriviumHandle *)handle;

	uint64_t ptr[5] = { 0 };
	memcpy( ptr , aptr , 288 / 8 );

	trvm->_A[0] = ptr[0];
	trvm->_A[1] = ptr[1] & 0x1FFFFFFFULL;

	trvm->_B[0] = (ptr[1] >> 29) | (ptr[2] << 35);
	trvm->_B[1] = (ptr[2] >> 29) & 0xFFFFFULL;

	trvm->_C[0] = (ptr[2] >> 49) | (ptr[3] << 15);
	trvm->_C[1] = (ptr[3] >> 49) | (ptr[4] << 15);

	if( (trvm->_A[0] | trvm->_A[1] | trvm->_B[0] | trvm->_B[1] | trvm->_C[0] | trvm->_C[1]) == 0 )
		trvm->_C[0] |= 0x7;
	return _SUCCESSV_( RCFID_TRVMWRITE , 2 );
}
/*-------------------------------------------------------------------------------------	METHOD	*/
RC_HANDLE APICALL trvm_flush( TRIVIUM_HANDLE RESTRICT handle , const size_t nrbits )
{
	if( handle == NULL )
		return _ERROR_( RCFID_TRVMFLUSH , INVALID_HANDLE_ERR );

	_TriviumInit( (struct _TriviumHandle *)handle , nrbits );

	return _SUCCESS_( RCFID_TRVMFLUSH );
}
/*-------------------------------------------------------------------------------------	ACCESSOR	*/
RC_HANDLE APICALL trvm_read( TRIVIUM_HANDLE RESTRICT handle , const size_t count , void *const RESTRICT ptr )
{
	if( handle == NULL )
		return _ERROR_( RCFID_TRVMREAD , INVALID_HANDLE_ERR );
	if( ptr == NULL )
		return _ERROR_( RCFID_TRVMREAD , INVALID_BUFFERPTR_ERR );
	if( count == 0 )
		return _ERROR_( RCFID_TRVMREAD , PARAMETER_UNDERFLOW_ERR );

	struct _TriviumHandle *const RESTRICT trvm = (struct _TriviumHandle *)handle;
	_triviumRead( ptr , count , trvm );

	return _SUCCESS_( RCFID_TRVMREAD );
}
