/**
 *  PROJECT Shangri-La Network
 *    @file fenecs_engine.c
 *   @brief Cypher engine oif the FENECS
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

#include "_fenecs.h"
#include "_array.h"
/*-------------------------------------------------------------------------------------		MACRO DEFINITION	*/
#define	NOISE_PRIME_STRIDE1	137	//	used in the _side_channel_noise()
#define	NOISE_PRIME_STRIDE2	53	//	used in the _side_channel_noise()
/*
 * f(R, K, r) = ROTL64( R + K , r ) ⊕ R
 *
 * - (R + K):  non-linear (carry chain)
 * - ROTL:     diffusion (spreads carry bits across the word)
 * - ⊕ R:      ensures output depends on both R and K in different ways
 *
 *  The rotation amount `r` is derived PER ROUND from the round key itself — no hardcoded constant remains anywhere in the round function:
 *  r(b,i) = 5 + 2 * ( ( K(b,i,0) >> 60 ) mod 14 ) where K(b,i,0) is word 0's 64-bit round key.
 *  r is always odd and lies in [5, 31], hence coprime with the 64-bit word length — no degenerate rotation (0 or 32) can ever be drawn.
 *  The decryptor recomputes the same r from the same key slice, so determinism (no nonce, reproducible ciphertext) is preserved and keystream consumption is UNCHANGED — the rotation rides on key material already drawn .
 */
#define FENECS_ROTL64( x , r )  (((x) << (r)) | ((x) >> (64 - (r))))

#define _ROTL16( x , r )  (((x) << (r)) | ((x) >> (16 - (r))))
#define _ROTL8( x , r )  (((x) << (r)) | ((x) >> (8 - (r))))
#define _SWAP_NIBBLE( a )	_ROTL8( a , 4 )

#define NOISE_BUF_SIZE 4096
#define NOISE_BUF_MASK (NOISE_BUF_SIZE - 1)

 /**
  *  Max feistel_block_byte = 32 * 8 = 256 bytes (32 uint64_t elements)
  */
#define MAX_FEISTEL_BLOCK_BYTE     (32 * 8)

/*-------------------------------------------------------------------------------------		TYPES	*/
/*-------------------------------------------------------------------------------------		GLOBAL VARIABLE	*/
/*-------------------------------------------------------------------------------------		LOCAL VARIABLES	*/
#if defined(MASK_DEBUG) && (MASK_DEBUG == 1)
static FILE *fd_mask_debug = NULL;
void APICALL fd_mask_debug_open( const char *const fname )
{
	fd_mask_debug = fopen( fname , "wt" );
}
void APICALL fd_mask_debug_close( void )
{
	if( fd_mask_debug != NULL )
		fclose( fd_mask_debug );
	fd_mask_debug = NULL;
}
#endif

/**
 *  Per-thread noise buffer: each thread primes its own cache lines, so concurrent encryptions no longer evict each other's primed lines.
 *	Zero-initialized per thread by the C runtime — no explicit init needed.
 *  Sized NOISE_BUF_SIZE + 64 so a 64-byte aligned window always exists inside it, since ALIGN() combined with TLS is not portable across toolchains.
 */
static TLS uint8_t _noise_raw[NOISE_BUF_SIZE + 64];
/*-------------------------------------------------------------------------------------		LOCAL METHODS	*/
/**
 *	Sliding window extraction: reads (count + 3) raw bytes already placed at the start of the destination buffer, and extracts count uint32_t entries by shifting 1 byte at a time.
 *
 *	Works in-place: raw[i..i+3] → dst[i], extracted backwards to avoid overwriting raw bytes before they are read.
 *
 *	Saves ~4× Trivium bytes compared to reading count × 4 independent bytes.Safe for diffusion and permutation (block/bit swaps are permutations, not encryption — correlation between adjacent entries doesn't compromise security).
 */
static inline void _sliding_window_u32( uint32_t *RESTRICT dst , uint32_t count )
{
	for( int32_t i = count - 1 ; i >= 0 ; i-- )
	{
		uint32_t tmp;
		LOAD_LE32( &tmp , (const uint8_t *)dst + i );
		dst[i] = tmp;
	}
}
/**
 *
 */
//	__________..........-----===== DIFFUSION =====-----..........__________
/**
 *	Returns a 64-byte aligned pointer into the calling thread's noise buffer.
 */
static inline uint8_t *_noise_buffer( void )
{
	uintptr_t p = (uintptr_t)_noise_raw;
	return (uint8_t *)((p + 63) & ~(uintptr_t)63);
}
/**
 *	Side channel noise used by _diffusion_process(), _permutation_process() & _feistelLoop()
 *
 *	The access pattern into the dummy buffer is data-independent (prime-stride linear), so the hardware prefetcher works and the compiler can vectorize the inner loop.
 *  data[j] is still read (XOR chain) to keep data lines in cache and prevent the optimizer from eliminating the loop, but it does NOT influence the memory address — closing the cache-timing side channel.
 */
static inline void _side_channel_noise( const uint8_t *const RESTRICT data , const size_t size , const uint32_t iterations )
{
	uint8_t *const dummy = _noise_buffer();	// per-thread, 64-byte aligned
	uint8_t acc = 0;

	for( uint32_t i = 0; i < iterations; i++ )
	{
		const uint32_t base = i * NOISE_PRIME_STRIDE1;  /* prime stride — good coverage, wraps at 4096 */
		for( size_t j = 0; j < size; j++ )
		{
			const uint32_t offset = (base + (uint32_t)j * NOISE_PRIME_STRIDE2) & NOISE_BUF_MASK;
			acc ^= dummy[offset] ^ data[j] ^ (uint8_t)(i ^ j);
		}
	}
	/**
	 *  volatile sink — prevents optimizer from removing the loop
	 */
	volatile uint8_t sink = acc;
	(void)sink;
}
/*
 *	Initialize the header and trailer for the diffusion to set on the whole message the initializaton must be swapped betweeen the header and the trailer as we need to undo the diffusion.
 *  The diffusion will be swapping two blocks identified by the element in the array At least 85% of blocks should be in different positions than their original location.
 *  The number of swapping is determined by the size of the data to swap and the total amount of bytes effectively swapped.
 *	As the same bytes may be swapped more than once (estimate 5% of the bytes will be swapped more than once), statistically speaking an average of 85% to 95% of the bytes will be swapped - 
 *	note that the same bytes may be swapped multiple times.
 */
static void _msg_diffusion_init( struct _FENECS_DRIVER_ *const RESTRICT driver , TRIVIUM_HANDLE trivium , _HANDLE_ARRAY *ha_msg_diffusion_hdr , _HANDLE_ARRAY *ha_msg_diffusion_trl )
{
	/**
	 * ```
	 *	Format:
	 *		num_partition = _dfs_part_dimin + (<uint32_t> % (_dfs_part_dimax - _dfs_part_dimin))
	 *		swap1 = <uint32_t> % adjusted_num_partition
	 *		swap2 = <uint32_t> % adjusted_num_partition
	 *	One record = 3 * uint32_t
	 *	Each swap touches ~2 partitions (2 / num_partition of datalength).
	 *	To touch (_dfs_part_rate / 100) of datalength:
	 *		swap_count_floor   = (_dfs_part_rate * _dfs_part_dimin) / 200	(e.g. 75 * 16 / 200 = 6)
	 *		swap_count_ceiling = (_dfs_part_rate * _dfs_part_dimax) / 200	(e.g. 75 * 64 / 200 = 24)
	 *	as a swap impact two blocks of approximately the same amount of data, we can devide by 2
	 * <=> in our example, the floor  = 6 and the ceiling is 24
	 * ```
	 */
	const uint32_t swap_count_floor = (driver->_engine_params._dfs_part_rate * driver->_engine_params._dfs_part_dimin) / 200;
	const uint32_t raw_ceiling = (driver->_engine_params._dfs_part_rate * driver->_engine_params._dfs_part_dimax) / 200;
	const uint32_t swap_count_ceiling = MAX( swap_count_floor + 2 , raw_ceiling );

	uint32_t hcount = 0;
	while( hcount <= swap_count_floor )
	{
		trvm_read( trivium , sizeof( hcount ) * 8 , &hcount );
		LOAD_LE32( &hcount , (const uint8_t *)&hcount );
		hcount = hcount % swap_count_ceiling;
	}

	uint32_t tcount = 0;
	while( tcount <= swap_count_floor )
	{
		trvm_read( trivium , sizeof( tcount ) * 8 , &tcount );
		LOAD_LE32( &tcount , (const uint8_t *)&tcount );
		tcount = tcount % swap_count_ceiling;
	}
	const uint32_t max_count = MAX( tcount , hcount );
	*(void **)ha_msg_diffusion_hdr = (void *)_array_create( sizeof( uint32_t ) * 3 , max_count );
	*(void **)ha_msg_diffusion_trl = (void *)_array_create( sizeof( uint32_t ) * 3 , max_count );

	/*
	 *  Sliding window: read (count + 3) bytes instead of count × 4. Extract uint32_t entries in-place, backwards.
	 *  Trivium stream order is identical for encrypt and decrypt — only the assignment to header/trailer changes.
	 */
	if( (driver->_type & FNC_CRYPTED) == FNC_CRYPTED )
	{
		if( _valid_array( *ha_msg_diffusion_trl ) )
		{
			(*ha_msg_diffusion_trl)->nr_items = tcount;
			uint32_t *RESTRICT dst = (uint32_t *)(*ha_msg_diffusion_trl)->ptr;
			trvm_read( trivium , (tcount * 3 + 3) * 8 , dst );
			_sliding_window_u32( dst , tcount * 3 );
		}
		if( _valid_array( *ha_msg_diffusion_hdr ) )
		{
			(*ha_msg_diffusion_hdr)->nr_items = hcount;
			uint32_t *RESTRICT dst = (uint32_t *)(*ha_msg_diffusion_hdr)->ptr;
			trvm_read( trivium , (hcount * 3 + 3) * 8 , dst );
			_sliding_window_u32( dst , hcount * 3 );
		}
	}
	else
	{
		if( _valid_array( *ha_msg_diffusion_hdr ) )
		{
			(*ha_msg_diffusion_hdr)->nr_items = tcount;
			uint32_t *RESTRICT dst = (uint32_t *)(*ha_msg_diffusion_hdr)->ptr;
			trvm_read( trivium , (tcount * 3 + 3) * 8 , dst );
			_sliding_window_u32( dst , tcount * 3 );
		}
		if( _valid_array( *ha_msg_diffusion_trl ) )
		{
			(*ha_msg_diffusion_trl)->nr_items = hcount;
			uint32_t *RESTRICT dst = (uint32_t *)(*ha_msg_diffusion_trl)->ptr;
			trvm_read( trivium , (hcount * 3 + 3) * 8 , dst );
			_sliding_window_u32( dst , hcount * 3 );
		}
	}
}
/**
 * Performs the diffusion process on the data by swapping blocks according to the provided handle array.
 * This function implements the block-level diffusion mechanism of the FENECS cipher. It swaps blocks of data according to the instructions stored in the handle array.
 *  The process includes side-channel protection measures to prevent timing attacks. The diffusion process works by:
 * 1. Pre-loading all data into L1 cache to prevent timing side-channel leaks
 * 2. Swapping blocks of data based on the swap instructions in the handle array
 * 3. Using SIMD instructions for optimized performance
 * 4. Post-processing cache normalization
 *
 *  @param driver Pointer to the FENECS driver context @param harray Handle array containing swap instructions
 */
static void _msg_diffusion_process( struct _FENECS_DRIVER_ *const RESTRICT driver , _HANDLE_ARRAY harray )
{
	/**
	 *  Calculate total data length in bytes
	 */
	const size_t datalength = driver->_data_len * driver->_engine_params._feistel_block_byte;

	/**
	 *  Side-channel protection: pre-load all data into L1 cache Ensures uniform cache access times regardless of previous cache state
	 */
	if( (driver->_engine_params._flags & FENECS_FLAG_SIDE_CHANNEL) == FENECS_FLAG_SIDE_CHANNEL )
	{
		volatile uint8_t *touch = (volatile uint8_t *)driver->_data;
		for( size_t j = 0 ; j < datalength ; j += 64 )
			(void)touch[j];
	}

	if( _valid_array( harray ) )
	{
		/**
		 *  Extract parameters from handle array
		 */
		const uint32_t count = harray->nr_items;
		const uint32_t *RESTRICT swapbuf = (const uint32_t *)harray->ptr;
		const bool decrypt = (driver->_type & FNC_CRYPTED) == FNC_CRYPTED;
		const uint32_t spread = max( 1 , driver->_engine_params._dfs_part_dimax - driver->_engine_params._dfs_part_dimin );
		uint8_t *data = (uint8_t *)driver->_data;

		/**
		 *  Process each swap instruction
		 */
		for( uint32_t i = 0; i < count; i += 1 )
		{
			/**
			 *  Determine index based on encryption/decryption direction
			 */
			const uint32_t idx = 3 * (decrypt ? (count - i - 1) : i);

			/**
			 *  For each swap , the diffusion will partition the data of the size determined by num_partition = [_dfs_part_dimin , _dfs_part_dimax[ From the num_partition , 
			 *	we will extract the number of bytes contained in a partition (base_partition_size).
			 *  As the number of byte of a partition may be smaller than num_partition, the last partition will automatically be out of bounds, 
			 *	this is why we need to adjust the num_partition using the base_partition_size as our new constraint get the number of proposed partition
			 */
			const uint32_t num_partition = driver->_engine_params._dfs_part_dimin + swapbuf[idx] % spread;
			/**
			 *  Oversize the number of byte a partition can contain.
			 */
			const uint32_t base_partition_size = (uint32_t)((datalength + num_partition - 1) / num_partition);
			/**
			 *  We need to adjust the number of partition to the base_partition_size if we want to remain within the boundaries.
			 */
			const uint32_t adjusted_num_partition = (uint32_t)((datalength + base_partition_size - 1) / base_partition_size);

			/**
			 *  Get block indices to swap, the range being [0,adjusted_num_partition[
			 */
			const uint32_t atblk1 = swapbuf[idx + 1] % adjusted_num_partition;
			const uint32_t atblk2 = swapbuf[idx + 2] % adjusted_num_partition;
			if( atblk1 == atblk2 )
				continue; // Skip if blocks are identical

			/**
			 *  Determine block size for swapping - the last block will have its maximum size at base_partition_size
			 */
			size_t block_size = base_partition_size;
			if( atblk1 == (adjusted_num_partition - 1) || atblk2 == (adjusted_num_partition - 1) )
				block_size = datalength - (adjusted_num_partition - 1) * base_partition_size;

			/**
			 *  Set pointers to blocks to swap
			 */
			uint8_t *RESTRICT ptr1 = data + base_partition_size * atblk1;
			uint8_t *RESTRICT ptr2 = data + base_partition_size * atblk2;
			size_t remaining = block_size;


			/* --- 32-byte chunks via AVX2 unaligned load/store --- */
			if( (driver->_round_mode & FEISTEL_ROUND_AVX2) == FEISTEL_ROUND_AVX2 )
				while( remaining >= 32 )
				{
					__m256i v1 = _mm256_loadu_si256( (const __m256i *)ptr1 );
					__m256i v2 = _mm256_loadu_si256( (const __m256i *)ptr2 );

					_mm256_storeu_si256( (__m256i *)ptr1 , v2 );
					_mm256_storeu_si256( (__m256i *)ptr2 , v1 );

					ptr1 += 32;
					ptr2 += 32;
					remaining -= 32;
				}
			/* --- 16-byte chunks via AVX/SSE2 unaligned load/store --- */
			if( (driver->_round_mode & FEISTEL_ROUND_SSE2) == FEISTEL_ROUND_SSE2 )
				while( remaining >= 16 )
				{
					__m128i v1 = _mm_loadu_si128( (const __m128i *)ptr1 );
					__m128i v2 = _mm_loadu_si128( (const __m128i *)ptr2 );

					_mm_storeu_si128( (__m128i *)ptr1 , v2 );
					_mm_storeu_si128( (__m128i *)ptr2 , v1 );

					ptr1 += 16;
					ptr2 += 16;
					remaining -= 16;
				}
			while( remaining >= 8 )
			{
				uint64_t v1 , v2;
				memcpy( &v1 , ptr1 , sizeof( v1 ) );
				memcpy( &v2 , ptr2 , sizeof( v2 ) );

				/**
				 *  Swap using a temporary — faster than XOR swap on modern CPUs
				 */
				uint64_t tmp = v1;
				v1 = v2;
				v2 = tmp;

				memcpy( ptr1 , &v1 , sizeof( v1 ) );
				memcpy( ptr2 , &v2 , sizeof( v2 ) );

				ptr1 += 8;
				ptr2 += 8;
				remaining -= 8;
			}

			/**
			 *  Handle remaining bytes (0 to 7)
			 */
			while( remaining > 0 )
			{
				uint8_t tmp = *ptr1;
				*ptr1 = *ptr2;
				*ptr2 = tmp;
				ptr1++;
				ptr2++;
				remaining--;
			}
		}

		/**
		 *  Clear the memory at the earliest
		 */
		_array_clear( harray );
	}

	/*
	 *	--- Post-swap: re-touch to normalise cache state ---
	 *	The post-sweep normalises the cache state so an attacker can't tell which blocks were recently written by measuring eviction timing afterward.
	 */
	if( (driver->_engine_params._flags & FENECS_FLAG_SIDE_CHANNEL) == FENECS_FLAG_SIDE_CHANNEL )
	{
		volatile uint8_t *touch = (volatile uint8_t *)driver->_data;
		for( size_t j = 0 ; j < datalength ; j += 64 )
			(void)touch[j];
	}
}
/**
 *
 */
//	__________..........-----===== PERMUTATION =====-----..........__________
/**
 * Bit permutations are linear over GF(2). This is not opinion — it's a theorem. For any bit permutation  P:
 *	```	P( a ⊕ b ) = P( a ) ⊕ P( b )		```
 *  This holds regardless of how the permutation pattern π is selected.
 *  Whether π comes from Trivium, a timestamp, or a static table — the resulting function is linear over GF(2).
 *	the cipher's security rests on 
 *		(a) keyed ARX within lanes, 
 *		(b) the obfuscation of the permutation pattern as the sole cross-bitvector mixer,
 *		(c) block-level diffusion across the message — with no third-party analysis available for any of it,
 *	hence the cryptanalysis suite is not optional garnish, it's the load-bearing evidence.
 *  The pattern π is derived from: Trivium( Hash( password ) ∥ Hash( padded M ) ∥ Trounded ) — Hash( padded M ) is _msg_hash, the SHA-512 over the whole padded buffer (see _fenecs_read). 
 *	An attacker who doesn't have the password cannot compute π, cannot construct the DDT, and cannot build linear approximation tables.
 */
static void _permutation_init( struct _FENECS_DRIVER_ *const RESTRICT driver , TRIVIUM_HANDLE trivium , _HANDLE_ARRAY harray )
{
	if( _valid_array( harray ) )
	{
		_array_clear( harray );

		/**
		 *  Packed uint32_t per entry: bits [0..11] = at0, bits [12..23] = at1, bits [24..31] = 8-bit bitmask
		 */
		uint32_t *RESTRICT BufferPtr = (uint32_t *)harray->ptr;

		/**
		 *  Read exact byte count for all permutation entries
		 */
		trvm_read( trivium , (size_t)harray->_dimension * harray->_elem_size * 8 , BufferPtr );

		harray->nr_items = harray->_dimension;
	}
}
/**
 *  Applies a keyed bit-level permutation across the L||R block using 32-bit entries generated by Trivium:
 *  bits [0..11] and [12..23] (masked by _permutation_mask) select two byte offsets (at0, at1), and bits [24..31] provide an 8-bit swap mask.
 *  For every bit set to 1 in bitmask, the corresponding bits of ptr[at0] and ptr[at1] are exchanged (in reverse order during decryption).
 */
static void _permutation_process( struct _FENECS_DRIVER_ *const driver , _HANDLE_ARRAY harray , uint64_t *const datablock )
{
#if defined(MASK_DEBUG) && (MASK_DEBUG == 1)
	if( (driver->_engine_params._flags & FENECS_PERM_ACTIVATE) == 0 )
		return;
#endif
	uint8_t *const ptr = (uint8_t *const)datablock;
	const size_t blockBytes = driver->_engine_params._feistel_block_byte;
	/* --- Side-channel: pre-load all data into L1 --- */
	if( (driver->_engine_params._flags & FENECS_FLAG_SIDE_CHANNEL) == FENECS_FLAG_SIDE_CHANNEL )
		_side_channel_noise( ptr , blockBytes , driver->_engine_params._permutation_noise_iteration );

	const bool decrypt = (driver->_type & FNC_CRYPTED) == FNC_CRYPTED;

	if( _valid_array( harray ) )
	{
		const uint16_t blkmask = driver->_engine_params._permutation_mask;
		const uint32_t count = harray->nr_items;
		const uint32_t *RESTRICT swapmask = (const uint32_t *)harray->ptr;
		for( uint_fast16_t i = 0 ; i < count ; i++ )
		{
			const uint32_t idx = decrypt ? (count - 1 - i) : i;
			const uint_fast16_t at0 = (uint_fast16_t)(swapmask[idx] >> 0) & blkmask;
			const uint_fast16_t at1 = (uint_fast16_t)(swapmask[idx] >> 12) & blkmask;
			const uint_fast8_t bitmask = (swapmask[idx] >> 24) & 0xff;

			if( at0 != at1 && bitmask != 0 )
			{
#if defined(MASK_DEBUG) && (MASK_DEBUG == 1)
			if( fd_mask_debug != NULL && bitmask  != 0 )
				fprintf( fd_mask_debug , "%d %d " , at0 , at1 );
#endif
				const uint_fast8_t byte0 = (uint8_t)ptr[at0];
				const uint_fast8_t byte1 = (uint8_t)ptr[at1];

				/**
				 *  Bits to swap of each byte
				 */
				const uint_fast8_t bit2swap0 = (uint8_t)(byte0 & bitmask);
				const uint_fast8_t bit2swap1 = (uint8_t)(byte1 & bitmask);

				/**
				 *  Correct: each byte keeps its own unmasked bits, gets the other byte's masked bits
				 */
				ptr[at0] = (uint8_t)((byte0 & ~bit2swap0) | bit2swap1);
				ptr[at1] = (uint8_t)((byte1 & ~bit2swap1) | bit2swap0);
			}
		}
		/**
		 *  Clear the memory at the earliest
		 */
		_array_clear( harray );
	}
	/* --- Side-channel noise ---
	 */
	if( (driver->_engine_params._flags & FENECS_FLAG_SIDE_CHANNEL) == FENECS_FLAG_SIDE_CHANNEL )
		_side_channel_noise( ptr , blockBytes , driver->_engine_params._permutation_noise_iteration );
}
/**
 *
 */
//	..........-----===== FEISTEL LOOP -----=====..........
/**
 *
 */
static void _feistel_init( struct _FENECS_DRIVER_ *const RESTRICT driver , TRIVIUM_HANDLE trivium , _HANDLE_ARRAY ha_msg_diffusion_hdr , _HANDLE_ARRAY ha_feistel , _HANDLE_ARRAY ha_msg_diffusion_trl )
{
	/**
	 *  Record in 3 different arrays the 2 diffusions and the Feistel loop mask
	 */
	if( (driver->_type & FNC_CRYPTED) == FNC_CRYPTED )
		_permutation_init( driver , trivium , ha_msg_diffusion_trl );
	else
		_permutation_init( driver , trivium , ha_msg_diffusion_hdr );

	if( _valid_array( ha_feistel ) )
	{
		/**
		 * ```
		 *	 _feistel_cap	decompose (floor=4)	bit read
		 *		6			4 + 1 + [0..1]		1 (  1)
		 *		8			4 + 1 + [0..3]		2 ( 11)
		 *	   12			4 + 1 + [0..7]		3 (111)
		 * ```
		 */
		uint8_t count = 0;
		if( driver->_engine_params._feistel_cap == 6 )
			trvm_read( trivium , 1 , &count );
		else if( driver->_engine_params._feistel_cap == 8 )
			trvm_read( trivium , 2 , &count );
		else if( driver->_engine_params._feistel_cap == 12 )
			trvm_read( trivium , 3 , &count );
		count = driver->_engine_params._feistel_floor + 1 + count;

		_array_clear( ha_feistel );
		trvm_read( trivium , count * (size_t)driver->_engine_params._feistel_block_byte * 8 , ha_feistel->ptr );
		{
			const size_t nwords = (size_t)count * (driver->_engine_params._feistel_block_byte / sizeof( uint64_t ));
			uint64_t *RESTRICT k = (uint64_t *)ha_feistel->ptr;
			for( size_t w = 0 ; w < nwords ; w++ )
				LOAD_LE64( &k[w] , &k[w] );
		}
		ha_feistel->nr_items = count;
	}

	/**
	 *  Encoding this is after the Feistel network but when decoding this will be before the Feistel network
	 */
	if( (driver->_type & FNC_CRYPTED) == FNC_CRYPTED )
		_permutation_init( driver , trivium , ha_msg_diffusion_hdr );
	else
		_permutation_init( driver , trivium , ha_msg_diffusion_trl );
}
static inline void _swap( uint_fast64_t *left , uint_fast64_t *right , const uint8_t size )
{
	for( uint_fast8_t i = 0; i < size ; i++ , left++ , right++ )
	{
		uint64_t swapbuf = *left;
		*left = *right;
		*right = swapbuf;
	}
}
/**
 * ── ARX rotation derivation ───────────────────────────────────────────────
 *	r(b,i) = 5 + 2 * ( nibble mod 14 ),  nibble = ( K(b,i,0) >> 60 ) & 0xF
 *
 *	Always ODD and in [5, 31] — every such value satisfies gcd(r, 64) = 1, so rotations compose into the full 64-residue cycle and the state never splits into independent words.
 *  Nibble values 14 and 15 fold onto 0 and 1, so r = 5 and r = 7 occur at rate 1/8 each, the other twelve at 1/16 — a negligible diffusion bias, not a key-dependent parameter.
 *  Derived from key material ALREADY drawn: zero extra Trivium consumption (Proposition 6 accounting untouched), and encrypt/decrypt derive the identical r from the identical key slice — no extra state to store.
 *  Constant-time: the value flows into shift counts only (rol reg, cl on x86, SSE2 _mm_sll_epi64/_mm_srl_epi64, AVX2 _mm256_sllv_epi64/_mm256_srlv_epi64) — no secret branch.
 *  Side-channel note: the rotation amount is key-dependent, so run the TVLA battery on FENECS_LIGHT (noise layer gated off) after this change.
 */
static inline uint8_t _round_rotation( const uint64_t round_key0 )
{
	const uint32_t nibble = (uint32_t)((round_key0 >> 60) & 0xFu);
	return (uint8_t)(5u + 2u * (nibble % 14u));		/* r ∈ {5, 7, ..., 31} */
}
/**
 *  ── ARX Scalar fallback ──
 */
static inline void _feistel_round_scalar_ARX( uint64_t *RESTRICT left , uint64_t *RESTRICT right , const uint64_t *RESTRICT mask , const uint8_t size , uint8_t i , const uint8_t rot )
{
	for( ; i < size; i++ )
	{
		const uint64_t old_l = left[i];
		const uint64_t f = FENECS_ROTL64( right[i] + mask[i] , rot ) ^ right[i];

		left[i] = right[i];		/* L' = R */
		/**
		 *  After — non-linear due to carry propagation
		 */
		right[i] = old_l ^ f;	/* R' = L ⊕ f(R, K) */
	}
}
/**
 *  ── SSE2: 128-bit, 2 × uint64_t per step ──
 */
static inline void _feistel_round_SSE2_ARX( uint64_t *RESTRICT left , uint64_t *RESTRICT right , const uint64_t *RESTRICT mask , const uint8_t size , uint8_t i , const uint8_t rot )
{
	/**
	 *  SSE2 has no per-word variable shift: _mm_sll_epi64/_mm_srl_epi64 apply ONE count to both lanes of the register — this is why r is derived per ROUND (uniform across lanes), not per lane.
	 */
	const __m128i cnt = _mm_cvtsi32_si128( rot );
	const __m128i cnt_inv = _mm_sub_epi64( _mm_set1_epi64x( 64 ) , cnt );
	while( i + 2 <= size )
	{
		__m128i vl = _mm_loadu_si128( (const __m128i *)(left + i) );
		__m128i vr = _mm_loadu_si128( (const __m128i *)(right + i) );
		__m128i vk = _mm_loadu_si128( (const __m128i *)(mask + i) );

		__m128i sum = _mm_add_epi64( vr , vk );
		__m128i rotl = _mm_or_si128(
			_mm_sll_epi64( sum , cnt ) ,
			_mm_srl_epi64( sum , cnt_inv ) );
		__m128i f = _mm_xor_si128( rotl , vr );

		__m128i new_r = _mm_xor_si128( vl , f );

		_mm_storeu_si128( (__m128i *)(left + i) , vr );
		_mm_storeu_si128( (__m128i *)(right + i) , new_r );
		i += 2;
	}
	_feistel_round_scalar_ARX( left , right , mask , size , i , rot );
}
/* --- AVX2: 256-bit, 4 × uint64_t per step --- */
/**
 *  AVX2 implementation of the ARX round function:
 * '''	f(R, K, r) = ROTL64(R + K, r) ⊕ R	'''
 *  The modular addition (R + K) provides non-linearity over GF(2) via carry propagation. This is the same ARX principle used by ChaCha20 and BLAKE2/3.
 *  The per-round rotation amount r is derived from word 0's round key (_round_rotation) — see the derivation note there.
 */
static inline void _feistel_round_AVX2_ARX( uint64_t *RESTRICT left , uint64_t *RESTRICT right , const uint64_t *RESTRICT mask , const uint8_t size , uint8_t i , const uint8_t rot )
{
	/**
	 *  Variable-count shifts (AVX2 _sllv/_srlv_epi64) with one broadcast count — identical semantics to the SSE2 path: r uniform across the round's lanes.
	 */
	const __m256i cnt = _mm256_set1_epi64x( (long long)rot );
	const __m256i cnt_inv = _mm256_sub_epi64( _mm256_set1_epi64x( 64 ) , cnt );
	while( i + 4 <= size )
	{
		__m256i vl = _mm256_loadu_si256( (const __m256i *)(left + i) );
		__m256i vr = _mm256_loadu_si256( (const __m256i *)(right + i) );
		__m256i vk = _mm256_loadu_si256( (const __m256i *)(mask + i) );

		/**
		 *  f = ROTL64( R + K, r ) ^ R
		 */
		__m256i sum = _mm256_add_epi64( vr , vk );             /* R + K */
		__m256i rotl = _mm256_or_si256(
			_mm256_sllv_epi64( sum , cnt ) ,
			_mm256_srlv_epi64( sum , cnt_inv ) );              /* ROTL64 */
		__m256i f = _mm256_xor_si256( rotl , vr );            /* ^ R */

		/**
		 *  R' = L ^ f,  L' = R
		 */
		__m256i new_r = _mm256_xor_si256( vl , f );

		_mm256_storeu_si256( (__m256i *)(left + i) , vr );
		_mm256_storeu_si256( (__m256i *)(right + i) , new_r );
		i += 4;
	}

	_feistel_round_SSE2_ARX( left , right , mask , size , i , rot );
}
static void _feistel_process( struct _FENECS_DRIVER_ *const driver , _HANDLE_ARRAY harray , uint64_t *const ptr )
{
	uint64_t *const RESTRICT left = ptr;

	/* --- Side-channel: pre-load data into L1 --- */
	if( (driver->_engine_params._flags & FENECS_FLAG_SIDE_CHANNEL) == FENECS_FLAG_SIDE_CHANNEL )
		_side_channel_noise( (const uint8_t *const)left , driver->_engine_params._feistel_block_byte , driver->_engine_params._feistel_noise_iteration );
	
	const uint8_t size = (uint8_t)(driver->_engine_params._feistel_block_byte / sizeof( uint64_t ));
	uint64_t *const RESTRICT right = ptr + size;

	if( _valid_array( harray ) )
	{
		const uint32_t count = harray->nr_items;
		uint64_t *RESTRICT maskbuf = (uint64_t *)harray->ptr;

		const bool decrypt = (driver->_type & FNC_CRYPTED) == FNC_CRYPTED;

		/**	
		*   '''
		*	Encryption:  L' = R,           R' = L ⊕ f(R , K , r)
		*	Decryption:  R = L',          L = R' ⊕ f( R , K , r ) = R' ⊕ f(L' , K , r)
		*	```
		*	The rotation amount r is derived PER ROUND from word 0's round key (_round_rotation) — decrypt reads the same key slice and derives the same r, so the reverse-order pass inverts the network exactly.
		*/
		if( (driver->_round_mode & FEISTEL_ROUND_AVX2) == FEISTEL_ROUND_AVX2 )
		{
			for( uint_fast32_t k = 0 ; k < count ; k++ )
			{
				const uint64_t *RESTRICT kmask = &maskbuf[(decrypt ? (count - 1 - k) : k) * size];
				const uint8_t rot = _round_rotation( kmask[0] );
				_feistel_round_AVX2_ARX( left , right , kmask , size , 0 , rot );
			}
		}
		else if( (driver->_round_mode & FEISTEL_ROUND_SSE2) == FEISTEL_ROUND_SSE2 )
		{
			for( uint_fast32_t k = 0 ; k < count ; k++ )
			{
				const uint64_t *RESTRICT kmask = &maskbuf[(decrypt ? (count - 1 - k) : k) * size];
				const uint8_t rot = _round_rotation( kmask[0] );
				_feistel_round_SSE2_ARX( left , right , kmask , size , 0 , rot );
			}
		}
		else
		{
			for( uint_fast32_t k = 0 ; k < count ; k++ )
			{
				const uint64_t *RESTRICT kmask = &maskbuf[(decrypt ? (count - 1 - k) : k) * size];
				const uint8_t rot = _round_rotation( kmask[0] );
				_feistel_round_scalar_ARX( left , right , kmask , size , 0 , rot );
			}
		}
		/**
		 *  Clear the memory at the earliest
		 */
		_array_clear( harray );

		/**
		 *  Swap array one more time to complete the feistel loop
		 */
		if( count > 0 )
			_swap( left , right , size );
	}
	if( (driver->_engine_params._flags & FENECS_FLAG_SIDE_CHANNEL) == FENECS_FLAG_SIDE_CHANNEL )
		_side_channel_noise( (const uint8_t *const)right , driver->_engine_params._feistel_block_byte , driver->_engine_params._feistel_noise_iteration );
}
/**
 *
 */
//	..........-----===== FEISTEL PROCESS - MODULE MAIN ENTRY -----=====..........
/**
 * Encode/decode main entry
 */
bool _fenecs_process( struct _FENECS_DRIVER_ *const RESTRICT driver , const uint64_t pwd[8] , const uint64_t crc64 )
{
	/**
	 *  generate the trivium key from the password + message hash + time validity The key is 100% obfuscated: it is imposible to access it but from the end-user
	 */
	TRIVIUM_HANDLE trivium = trvm_create_pwd( pwd , driver->_msg_hash , crc64 , 0 , driver->_engine_params._rounding );
	if( trivium == NULL )
		return false;

	_HANDLE_ARRAY ha_msg_diffusion_hdr = NULL;
	_HANDLE_ARRAY ha_msg_diffusion_trl = NULL;
	/*
	 *	Create two swap-instruction arrays – one for the diffusion before the Feistel network and a second one after the Feistel network.
	 *  When decoding, the header and trailer arrays are populated in swapped order so the diffusion is inverted.
	 *	The minimum and maximum partition counts are determined automatically from the padded message size in _set_fbb_from_size().
	 */
	if( (driver->_engine_params._flags & FENECS_MSG_DIFFUSION_ACTIVATE) == FENECS_MSG_DIFFUSION_ACTIVATE )
	{
		_msg_diffusion_init( driver , trivium , &ha_msg_diffusion_hdr , &ha_msg_diffusion_trl );

		/**
		 *  Apply or invert block-swapping diffusion before running the Feistel cipher processing on the message
		 */
		_msg_diffusion_process( driver , ha_msg_diffusion_hdr );
	}

	/**
	 *	perm_rate is the percentage of half-block bytes to touch; each swap entry affects two bytes, hence the factor 200 (yields swap entry count).
	 */
	const uint16_t max_nr_bytes_to_perm = (driver->_engine_params._perm_rate * driver->_engine_params._feistel_block_byte) / 200;
#if defined(MASK_DEBUG) && (MASK_DEBUG == 1)
	const uint16_t perm_capacity = max_nr_bytes_to_perm;
	fprintf( fd_mask_debug , "%d\n" , 2 * driver->_engine_params._feistel_block_byte );
#else
	const uint16_t perm_capacity = (driver->_engine_params._flags & FENECS_PERM_ACTIVATE) == 0 ? 0 : max_nr_bytes_to_perm;
#endif
	/**
	 *  Creates the handle of the arrays for the permutations and the feistel key
	 */
	_HANDLE_ARRAY ha_permutation_hdr = _array_create( sizeof( uint32_t ) , perm_capacity );
	_HANDLE_ARRAY ha_permutation_trl = _array_create( sizeof( uint32_t ) , perm_capacity );

	const int nr_feistel_loop = ((driver->_engine_params._flags & FENECS_FSTL_ACTIVATE) == FENECS_FSTL_ACTIVATE) ? driver->_engine_params._feistel_cap : 0;
	_HANDLE_ARRAY ha_feistel = _array_create( driver->_engine_params._feistel_block_byte , nr_feistel_loop );
	if( ha_permutation_hdr != NULL && ha_permutation_trl != NULL && ha_feistel != NULL )
	{
		uint64_t *RESTRICT ptr = driver->_data;
		const size_t count = driver->_data_len;
		/**
		 *  Loop of the data each step is a _feistel_block_byte / (uint64_t) then multiply by 2 to have the next feistel cycle data
		 */
		for( size_t i = 0 ; i < count ; i += 2 , ptr += 2 * (driver->_engine_params._feistel_block_byte / sizeof( uint64_t )) )
		{
			/**
			 *  Extract from the trivium the array holding the feistel key, permutation data to apply or recover the data
			 */
			_feistel_init( driver , trivium , ha_permutation_hdr , ha_feistel , ha_permutation_trl );
#if defined(MASK_DEBUG) && (MASK_DEBUG == 1)
			if( fd_mask_debug != NULL )
				fputc( ' ' , fd_mask_debug );	//	 printf( fd_mask_debug , "%zu " , i * 2 * driver->_engine_params._feistel_block_byte );
#endif
			/**
			 *  apply or strip permutation over the L[] and R[] processing vector before running the feistel loop on the vector
			 */
			_permutation_process( driver , ha_permutation_hdr , ptr );

			/**
			 *  Feistel loop
			 */
			_feistel_process( driver , ha_feistel , ptr );

			/**
			 *  apply or strip a permutation on the ciphered feistel L and R processing vector
			 */
			_permutation_process( driver , ha_permutation_trl , ptr );
#if defined(MASK_DEBUG) && (MASK_DEBUG == 1)
			if( fd_mask_debug != NULL )
				fprintf( fd_mask_debug , "\n" );
#endif
		}

		/**
		 *  create or cleared the diffusion (diffusion) of block swapping on the feistel ciphered processing of the message
		 */
		if( (driver->_engine_params._flags & FENECS_MSG_DIFFUSION_ACTIVATE) == FENECS_MSG_DIFFUSION_ACTIVATE )
			_msg_diffusion_process( driver , ha_msg_diffusion_trl );
	}
	/**
	 *  Free all memory
	 */
	trvm_close( &trivium );
	_array_destroy( &ha_permutation_hdr );
	_array_destroy( &ha_feistel );
	_array_destroy( &ha_permutation_trl );
	_array_destroy( &ha_msg_diffusion_hdr );
	_array_destroy( &ha_msg_diffusion_trl );
	return (driver->_engine_params._flags & (FENECS_MSG_DIFFUSION_ACTIVATE | FENECS_PERM_ACTIVATE | FENECS_FSTL_ACTIVATE)) != 0;
}
