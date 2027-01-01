/**
 *  PROJECT Shangri-La Network
 *    @file avx.c
 *   @brief predicate to use AVX or SSE2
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

/*-------------------------------------------------------------------------------------		LOCAL VARIABLES	*/
static TLS bool _support_evaluated = false;
static bool _hasSSE2 = false;
static bool _hasAVX = false;
static bool _hasAVX2 = false;

/*-------------------------------------------------------------------------------------		LOCAL METHODS	*/
/**
 *	Portability layer over CPUID: forces subleaf 0, which plain __cpuid does not guarantee on MSVC (ECX undefined).
 */
static inline void _cpuid( int info[4] , const int leaf , const int subleaf )
{
#ifdef _MSC_VER
	__cpuidex( info , leaf , subleaf );
#else
	__cpuid_count( leaf , subleaf , info[0] , info[1] , info[2] , info[3] );
#endif
}

/**
 *	XGETBV(0): returns the XCR0 bitmask of the OS-saved register state.
 *	Bit 1 = XMM, bit 2 = YMM. AVX is usable only if both are saved.
 */
static inline uint64_t _xcr0( void )
{
#ifdef _MSC_VER
	return _xgetbv( 0 );
#else
	uint32_t lo , hi;
	__asm__ __volatile__( "xgetbv" : "=a"(lo) , "=d"(hi) : "c"(0) );
	return ((uint64_t)hi << 32) | lo;
#endif
}

/**
 *	Single hardware probe. Each flag is written exclusively from the CPUID bit that defines it — no cross-contamination, and the flags describe
 *	the machine, not the build.
 */
static void _probe_cpu( void )
{
	int cpuInfo[4];

	_cpuid( cpuInfo , 0 , 0 );					// max standard leaf
	if( cpuInfo[0] < 1 )
		return;							// no CPUID: stay scalar

	_cpuid( cpuInfo , 1 , 0 );					// feature flags
	_hasSSE2 = (cpuInfo[3] & (1 << 26)) != 0;			// EDX.SSE2
	if( !_hasSSE2 )
		return;

	const bool osxsave = (cpuInfo[2] & (1 << 27)) != 0;		// ECX.OSXSAVE
	const bool avx_cpu = (cpuInfo[2] & (1 << 28)) != 0;		// ECX.AVX
	if( !osxsave || !avx_cpu )
		return;
	if( (_xcr0() & 0x6) != 0x6 )					// XMM+YMM must be OS-saved
		return;
	_hasAVX = true;

	if( cpuInfo[0] < 7 )
		return;							// leaf 7 not implemented
	_cpuid( cpuInfo , 7 , 0 );					// extended features, subleaf 0
	_hasAVX2 = (cpuInfo[1] & (1 << 5)) != 0;			// EBX.AVX2
}

/*-------------------------------------------------------------------------------------		EXPORTED METHODS	*/
bool APICALL _supportsAVX2( void )
{
	if( !_support_evaluated )
	{
		_support_evaluated = true;
		_probe_cpu();
	}
	return _hasAVX2;
}

bool APICALL _supportsAVX( void )
{
	if( !_support_evaluated )
	{
		_support_evaluated = true;
		_probe_cpu();
	}
	return _hasAVX;
}

bool APICALL _supportsSSE2( void )
{
	if( !_support_evaluated )
	{
		_support_evaluated = true;
		_probe_cpu();
	}
	return _hasSSE2;
}
