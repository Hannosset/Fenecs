/**
 *  PROJECT Shangri-La Network
 * @file platform_abstraction.h
 *   @brief windows and linux interrface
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
#ifndef __PLATFORM_ABSTRACTION_INCLUDED__
#define __PLATFORM_ABSTRACTION_INCLUDED__

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

 /* Platform Detection */
#if defined(_WIN32) || defined(_WIN64) || defined(_WINDOWS )
#	pragma warning(disable : 4996)
#	define PLATFORM_WINDOWS
#	define PLATFORM_NAME "Windows"
#	include <windows.h>
#	include <wincrypt.h>
#	include <direct.h>
#	define PATH_SEPARATOR '\\'
#	define snprintf _snprintf
#	define MAKE_DIR(path) _mkdir(path)
#else
#	define PLATFORM_LINUX
#	define PLATFORM_NAME "Linux"
#	include <unistd.h>
#	include <sys/stat.h>
#	include <sys/random.h>
#	include <time.h>
#	include <errno.h>
#	define PATH_SEPARATOR '/'
#	define MAKE_DIR(path) mkdir(path, 0755)
#endif

#ifdef __cplusplus
extern "C" {
#endif

	/* Function Declarations */
	void platform_init( void );
	void platform_cleanup( void );
	double platform_get_time_ms( void );
	uint32_t platform_random( void );
	void platform_sleep_ms( uint32_t ms );
	int platform_file_exists( const char *path );
	int platform_delete_file( const char *path );

	/* High-resolution timer */
	struct platform_timer
	{
#ifdef PLATFORM_WINDOWS
		LARGE_INTEGER freq;
		LARGE_INTEGER start;
#else
		struct timespec start;
#endif
	};

	void platform_timer_init( struct platform_timer *const timer );
	double platform_timer_elapsed_msecs( struct platform_timer *const timer );

	/**
	 *	What: best-effort machine id — PROCESSOR_IDENTIFIER/OS on Windows, uname
	 *		sysname/machine on POSIX, a fixed string elsewhere.
	 *	WHY: provenance without external tools; the caller can overwrite the field
	 *		with one report_field() call when the exact CPU string is wanted.
	 */
	static void detect_machine( char *dst , const size_t size )
	{
#if defined( _WIN32 )
		const char *cpu = getenv( "PROCESSOR_IDENTIFIER" );
		const char *os = getenv( "OS" );
		snprintf( dst , size , "%s / %s" , cpu ? cpu : "unknown CPU" , os ? os : "Windows" );
#elif defined( __unix__ ) || defined( __APPLE__ )
		struct utsname un;
		if( uname( &un ) == 0 )
			snprintf( dst , size , "%s %s" , un.sysname , un.machine );
		else
			snprintf( dst , size , "unknown POSIX" );
#else
		snprintf( dst , size , "unknown platform" );
#endif
	}
	/**
	 *	What: compiler id from the predefined macros — MSVC, clang or gcc version.
	 *	WHY: provenance; the optimization-flag class the caller adds via
	 *		report_field( "Compiler flags" , ... ) if wanted.
	 */
	static void compiler_id( char *dst , const size_t size )
	{
#if defined( _MSC_VER )
		snprintf( dst , size , "MSVC %d" , _MSC_VER );
#elif defined( __clang__ )
		snprintf( dst , size , "clang %s" , __clang_version__ );
#elif defined( __GNUC__ )
		snprintf( dst , size , "gcc %s" , __VERSION__ );
#else
		snprintf( dst , size , "unknown compiler" );
#endif
	}
#ifdef __cplusplus
}
#endif

#endif	//	__PLATFORM_ABSTRACTION_INCLUDED__