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
 /**
 * @file platform_abstraction.h
 * @brief Cross-platform abstraction layer for Windows and Linux
 */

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
#	include <direct.h>
#	include <io.h>
#	define PATH_SEPARATOR '\\'
#	define snprintf _snprintf
#else
#	define PLATFORM_LINUX
#	define PLATFORM_NAME "Linux"
#	include <unistd.h>
#	include <sys/stat.h>
#	include <time.h>
#	include <errno.h>
#	define PATH_SEPARATOR '/'
#endif

/* Function Declarations */
void platform_init( void );
void platform_cleanup( void );
double platform_get_time_ms( void );
uint32_t platform_random( void );
void platform_sleep_ms( uint32_t ms );
int platform_file_exists( const char *path );
int platform_delete_file( const char *path );
int platform_stdin_is_tty( void );

/* High-resolution timer */
typedef struct
{
#ifdef PLATFORM_WINDOWS
	LARGE_INTEGER freq;
	LARGE_INTEGER start;
#else
	struct timespec start;
#endif
} PlatformTimer;

void platform_timer_init( PlatformTimer *timer );
double platform_timer_elapsed_ms( PlatformTimer *timer );

#endif	//	__PLATFORM_ABSTRACTION_INCLUDED__