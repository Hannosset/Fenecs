/**
 *  PROJECT Shangri-La Network
 * @file cstdhdr.h
 *   @brief Standard C Headers including all major important header files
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
#ifndef __CSTDHDR_H_INCLUDED__
#define __CSTDHDR_H_INCLUDED__

 /*-------------------------------------------------------------------------------------		COMPILER DEPENDENCIES	*/
#ifdef _MSC_VER
#ifndef _CRT_SECURE_NO_WARNINGS
#	define _CRT_SECURE_NO_WARNINGS
#endif
#   define _CRT_NONSTDC_NO_DEPRECATE
#   define SIZET_FMT    "%lld"
#   define I64_XFMT    "0x%016llx"
#else
#	pragma clang diagnostic push
#	pragma clang diagnostic ignored "-Wundef"
#	pragma clang diagnostic ignored "-Wreserved-id-macro"
//#	pragma clang diagnostic ignored "-Wreserved-identifier"
//#	pragma clang diagnostic ignored "-Wreserved-macro-identifier"
#	pragma clang diagnostic ignored "-Wimplicit-function-declaration"
#	pragma clang diagnostic ignored "-Wunneeded-internal-declaration"
#	pragma clang diagnostic ignored "-Wdeclaration-after-statement"
#   define SIZET_FMT    "%ld"
#   define I64_XFMT    "0x%016lx"
#endif // _MSC_VER

//	Comment this line if your processor is BigEndian (MC68K family for example)
#define LITTLE_ENDIAN   1

/*-------------------------------------------------------------------------------------		HEADERS	*/
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <stdarg.h>
#include <stdbool.h>
#include <ctype.h>
#include <limits.h>
#include <time.h>
#include <math.h>
#include <errno.h>
#include <assert.h>

#ifdef __cplusplus
#	define DECLARE	extern "C"
#else
#	define DECLARE	extern
#endif // __cplusplus

/*-------------------------------------------------------------------------------------		OS DEPENDENCIES	*/
#ifdef __cplusplus
extern "C" {
#endif
	typedef uint8_t boolean;

#ifdef _MSC_VER
#	include <conio.h>
#	define WIN32_LEAN_AND_MEAN
#	include <windows.h>
	typedef void *pthread_t;
#	define TLS __declspec(thread)
#	define PLATFORM_WINDOWS
#	define PLATFORM_NAME "Windows"
#	include <intrin.h>
#	define ALIGN(x) __declspec(align(x))
#	define RESTRICT __restrict
#	define INLINE __forceinline
#	define ATTR_UNUSED
#	define POPCNT8(x) __popcnt((unsigned char)(x))
#	define POPCOUNT16(x) __popcnt16(x)
#	define POPCOUNT32(x) __popcnt32(x)
#	define POPCOUNT64(x) __popcnt64(x)
#else
#	define APICALL
#	ifndef _OPEN_THREADS
#		define _OPEN_THREADS
#	endif
#	include <pthread.h>
#	define TLS __thread
#	include <unistd.h>
#	define PLATFORM_LINUX
#	define PLATFORM_NAME "Linux"
#	include <x86intrin.h>
#	define ALIGN(x) __attribute__((aligned(x)))
#	define RESTRICT __restrict__
#	define INLINE __attribute__((always_inline)) inline
#	define ATTR_UNUSED __attribute__((unused))
#	include <cpuid.h>
#	define POPCNT8(x) __builtin_popcount((unsigned char)(x))
#	define POPCOUNT16(x) __builtin_popcountll(x)
#	define POPCOUNT32(x) __builtin_popcountll(x)
#	define POPCOUNT64(x) __builtin_popcountll(x)
#endif // _MSC_VER
#include "return_code.h"
	/*-------------------------------------------------------------------------------------		MACRO DEFINITION	*/
#define False 0
#define True  !0

#define INVALID_POINTER	((void *)0xFFFFFFFFFFFFFFFFULL)

#ifndef MAX
#define MAX(a,b) ((a) > (b) ? (a) : (b))
#endif
#define MAX3(a,b,c) MAX( (a), MAX( (b) , (c) ) )

#ifndef MIN
#	define MIN(a,b)	((a) > (b) ? (b) : (a))
#endif
#define MIN3(a,b,c) MIN( (a), MIN( (b) , (c) ) )


	/*-------------------------------------------------------------------------------------		COMMON INLINES	*/
	// Secure memory clearing (prevents compiler optimization)
	static inline void secure_zero_memory( const void *const RESTRICT ptr , size_t len )
	{
		volatile unsigned char *p = (volatile unsigned char *)ptr;
		while( len-- )
			*p++ = 0;
		// Limits the compiler optimizations that can reorder memory accesses across the point of the call.
#ifdef _MSC_VER
		_ReadWriteBarrier();
#else
		__asm__ __volatile__( "" ::: "memory" );
#endif
	}
	// Constant-time comparison - returns 0 if equal, non-zero otherwise
	static inline int _constant_time_memcmp( const void *const RESTRICT a , const void *const RESTRICT b , const size_t len )
	{
		const volatile uint8_t *pa = (const volatile uint8_t *)a;
		const volatile uint8_t *pb = (const volatile uint8_t *)b;
		volatile uint8_t result = 0;

		for( size_t i = 0; i < len; i++ )
			result |= pa[i] ^ pb[i];

		return result;  // Returns 0 only if all bytes equal
	}
	// Constant-time hash comparison - returns 0 if equal, non-zero otherwise
	static inline int _memcmp_hash( const uint64_t *const RESTRICT h1 , const uint64_t *const RESTRICT h2 )
	{
		volatile uint64_t diff = 0;
		for( int i = 0 ; i < 8 ; i++ )
			diff |= h1[i] ^ h2[i];
		return (int)(diff != 0);
	}
	/**
	 * Reset the file length to 0 after backing up the existing file with suffix .bk<num> (up to .bk2)
	 */
	static void inline reset_file( const char *const filename )
	{
		FILE *fd = fopen( filename , "rb" );
		if( fd != NULL )
		{
			fclose( fd );

			int i = 3;
			char tmp[FILENAME_MAX] = { 0 };
			if( snprintf( tmp , sizeof( tmp ) , "%s.bk%d" , filename , --i ) >= (int)sizeof( tmp ) )
				return;
			fd = fopen( tmp , "r" );
			while( fd != NULL && i > 0 )
			{
				fclose( fd );
				if( snprintf( tmp , sizeof( tmp ) , "%s.bk%d" , filename , --i ) >= (int)sizeof( tmp ) )
					return;
				fd = fopen( tmp , "r" );
			}
			if( fd != NULL )
			{
				fclose( fd );
				if( snprintf( tmp , sizeof( tmp ) , "%s.bk%d" , filename , 1 ) >= (int)sizeof( tmp ) )
					return;
				remove( tmp );
			}			
			rename( filename , tmp );

			fd = fopen( filename , "wb" );
			if( fd != NULL )
				fclose( fd );
		}
	}
	/**
	 *  Interpret raw little-endian bytes as native host words. On LE hosts these compile to memcpy - zero behavioral change.
	 *  On BE hosts they reorder bytes, giving identical numeric words.
	 */
#if defined(FENECS_LITTLE_ENDIAN) && (FENECS_LITTLE_ENDIAN == 1)
#	define LOAD_LE32( dst , src )	memcpy( (dst) , (src) , sizeof( uint32_t ) )
#	define LOAD_LE64( dst , src )	memcpy( (dst) , (src) , sizeof( uint64_t ) )
#else
	static inline uint32_t load_le32( const uint8_t *const RESTRICT src )
	{
		return	(uint32_t)src[0] | ((uint32_t)src[1] << 8) |
			((uint32_t)src[2] << 16) | ((uint32_t)src[3] << 24);
	}
	static inline uint64_t load_le64( const uint8_t *const RESTRICT src )
	{
		return	(uint64_t)load_le32( src ) | ((uint64_t)load_le32( src + 4 ) << 32);
	}
#	define LOAD_LE32( dst , src )	( (*(uint32_t *RESTRICT)(dst)) = load_le32( (const uint8_t *RESTRICT)(src) ) )
#	define LOAD_LE64( dst , src )	( (*(uint64_t *RESTRICT)(dst)) = load_le64( (const uint8_t *RESTRICT)(src) ) )
#endif
#	ifdef __cplusplus
}
#	endif

#endif
