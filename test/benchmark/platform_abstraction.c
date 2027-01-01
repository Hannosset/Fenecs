/**
 *  PROJECT Shangri-La Network
 *    @file platform_abstraction.c
 *   @brief windows and linux functions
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
#include "platform_abstraction.h"

#ifdef PLATFORM_WINDOWS

static LARGE_INTEGER g_timer_freq;

void platform_init( void )
{
	QueryPerformanceFrequency( &g_timer_freq );
	srand( (unsigned)GetTickCount() );
}

void platform_cleanup( void )
{
/* Nothing to cleanup on Windows */
}

double platform_get_time_ms( void )
{
	LARGE_INTEGER now;
	QueryPerformanceCounter( &now );
	return (double)(now.QuadPart * 1000.0) / g_timer_freq.QuadPart;
}

uint32_t platform_random( void )
{
	return (uint32_t)rand();
}

void platform_sleep_ms( uint32_t ms )
{
	Sleep( ms );
}

int platform_file_exists( const char *path )
{
	DWORD attrib = GetFileAttributesA( path );
	return (attrib != INVALID_FILE_ATTRIBUTES && !(attrib & FILE_ATTRIBUTE_DIRECTORY));
}

int platform_delete_file( const char *path )
{
	return DeleteFileA( path ) ? 0 : -1;
}

void platform_timer_init( struct platform_timer *const timer )
{
	QueryPerformanceFrequency( &timer->freq );
	QueryPerformanceCounter( &timer->start );
}

double platform_timer_elapsed_msecs( struct platform_timer *const timer )
{
	LARGE_INTEGER now;
	QueryPerformanceCounter( &now );
	return (double)((now.QuadPart - timer->start.QuadPart) * 1000.0) / timer->freq.QuadPart;
}
#else /* PLATFORM_LINUX */
void platform_init( void )
{
	struct timespec ts;
	clock_gettime( CLOCK_REALTIME , &ts );
	srand( (unsigned)(ts.tv_nsec ^ ts.tv_sec) );
}

void platform_cleanup( void )
{
/* Nothing to cleanup on Linux */
}

double platform_get_time_ms( void )
{
	struct timespec ts;
	clock_gettime( CLOCK_MONOTONIC , &ts );
	return (ts.tv_sec * 1000.0) + (ts.tv_nsec / 1000000.0);
}

uint32_t platform_random( void )
{
	return (uint32_t)random();
}

void platform_sleep_ms( uint32_t ms )
{
	usleep( ms * 1000 );
}

int platform_file_exists( const char *path )
{
	return (access( path , F_OK ) == 0);
}

int platform_delete_file( const char *path )
{
	return unlink( path );
}

void platform_timer_init( struct platform_timer *timer )
{
	clock_gettime( CLOCK_MONOTONIC , &timer->start );
}

double platform_timer_elapsed_msecs( struct platform_timer *timer )
{
	struct timespec now;
	clock_gettime( CLOCK_MONOTONIC , &now );
	double sec = (double)(now.tv_sec - timer->start.tv_sec);
	double nsec = (double)(now.tv_nsec - timer->start.tv_nsec);
	return (sec * 1000.0) + (nsec / 1000000.0);
}

#endif
