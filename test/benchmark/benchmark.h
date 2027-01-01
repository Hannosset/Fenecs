/**
 *  PROJECT Shangri-La Network
 *    @file benchmark.h
 *   @brief Benchmark main common header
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
#ifndef __BENCHMARK_H_INCLUDED__
#define __BENCHMARK_H_INCLUDED__

#include <locale.h>

/**
 *	BENCHMARK — shared toolkit header.
 *	What: the standard run parameters, bit access into packed buffers, size formatting, and the Sidak combination of sub-p-values.
 *	WHY: the NIST tests, the cryptanalysis suites and the design-implementation suites all draw from this one place — so every battery reports the same way.
 */

#include "crypt.h"
#include <assert.h>
#include "platform_abstraction.h"
#include "trace.h"
#include "nist_math.h"
#include "prng.h"
#include "cipher.h"
#include "nist_framework.h"

/*-------------------------------------------------------------------------------------	MACRO DEFINITION	*/
/**
 *	What: the battery's standard run parameters.
 *		ALPHA — the significance level behind every pass bar in the battery.
 *		NIST_TESTS_COUNT — the number of statistical tests in the NIST battery.
 *		CANONICAL_ITERATION, CANONICAL_BIT_SIZE, DEV_BIT_SIZE — the standard run shape (inferred from the names; the consumers live in nist_framework.h, which is not yet in this audit).
 *	WHY: one place holds the run shape, so every suite's report stays comparable.
 */
#define CANONICAL_ITERATION	100
#define CANONICAL_BIT_SIZE	2048 * 1024
#define DEV_BIT_SIZE		1350000
#define ALPHA				0.01

#define NIST_TESTS_COUNT 16

#define P_FLOOR 1e-300

#ifdef __cplusplus
extern "C" {
#endif
	/*-------------------------------------------------------------------------------------	EXTERNAL VARIABLES	*/
	extern const NistTestParams nist_tests[];

	//	--------------------------------------------------------------------------------- INLINE FUNCTIONS
/**
 *	What: delivers bit idx of a packed buffer — MSB-first inside each byte.
 *	WHY: every test that unpacks the ciphertext itself shares this one order — a second order would permute the sequence and silently change every such test.
 */
	static inline int get_bit( const uint8_t *buf , const size_t idx )
	{
		return (buf[idx >> 3] >> (7 - (idx & 7))) & 1;
	}
	static inline const char *float_thsep( const double qty , char *const buf , const size_t buflen )
	{
		const uint32_t decimal = (uint32_t)((size_t)(qty * 1000) % 1000);
		const uint32_t integer = (uint32_t)qty;
		
		if( qty < 1000 )
			snprintf( buf , buflen , "%d.%03d" , (int)integer , decimal );
		else if( qty < 1000000 )
			snprintf( buf , buflen , "%d,%03d.%03d" , (int)(integer / 1000) , (int)integer % 1000  , decimal );
		else
			snprintf( buf , buflen , "%d,%03d,%03d.%03d" , (int)(integer / 1000000) , ((int)integer % 1000000) / 1000 , (int)integer % 1000  , decimal );
		return buf;
	}

	static inline const char *format_thsep( const size_t qty , char *const buf , const size_t buflen )
	{
		if( qty < 1000 )
			snprintf( buf , buflen , "%d" , (int)qty );
		else if( qty < 1000000 )
			snprintf( buf , buflen , "%d,%03d" , (int)(qty / 1000) , (int)qty % 1000 );
		else
			snprintf( buf , buflen , "%d,%03d,%03d" , (int)(qty / 1000000) , ((int)qty % 1000000) / 1000 , (int)qty % 1000 );
		return buf;
	}
	static inline const char *format_size( const size_t bytes , char *const buf , const size_t buflen )
	{
		if( bytes >= 1048576 )
			snprintf( buf , buflen , "%1.2f MB" , bytes / 1048576.0 );
		else if( bytes >= 1024 )
			snprintf( buf , buflen , "% 4.1f KB" , bytes / 1024.0 );
		else
			snprintf( buf , buflen , "%zu B" , bytes );
		return buf;
	}
	static inline const char *format_elapsed_time( const double qty , char *const buf , const size_t buflen )
	{
		if( qty < 1000 )
		{
			float_thsep( qty , buf , buflen );
			strcat( buf , " ms" );
		}
		else
		{
			size_t secs = (size_t)(qty / 1000);
			if( secs < 10 )
				snprintf( buf , buflen , "%.2f sec" , (qty / 1000.0) );
			else if( secs < 60 )
				snprintf( buf , buflen , "%.1f sec" , (qty / 1000.0) );
			else
			{
				snprintf( buf , buflen , "%zu\' %zu\"" , secs/60 , secs %60 );
			}
		}
		return buf;
	}
	/**
	 *	What: combines k sub-p-values into one sample p-value — 1 - (1 - min_p)^k.
	 *	WHY: several sub-tests judge one sample; the battery needs a single verdict per sample.
	 *	NOTE: conservative under positive correlation (Serial), exact under independence (Excursion Variant — disjoint states).
	 *	NOTE: any sub-p-value <= 0 propagates as an invalid sample — the combination returns 0.
	 */
	static inline double sidak_combine( const double *const p_values , const size_t k )
	{
		double min_p = 1.0;
		for( size_t st = 0 ; st < k ; st++ )
		{
			if( p_values[st] <= 0.0 )
				return 0.0;					/* invalid sample propagates */
			if( p_values[st] < min_p )
				min_p = p_values[st];
		}
		return -expm1( (double)k * log1p( -min_p ) );
	}

#ifdef __cplusplus
}
#endif

#include "ca_framework.h"
#include "cryptanalysis.h"
#include "di_framework.h"
#include "perf_framework.h"
#include "report.h"

#endif	//	__BENCHMARK_H_INCLUDED__