/**
 *  PROJECT Shangri-La Network
 *    @file trace.c
 *   @brief log trace implementaion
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

static FILE *log_fp = NULL;

static bool trace_activated = true;

/**
 *  Silence/un-silence ALL trace output.
 *  The NIST framework brackets every per-cipher trace line between encode(cipher) and eval_result(cipher) ? the flag makes that bracket atomic:
 *  the cipher name, the test's stat fragments and the verdict fragment live or die together.
 */
bool trace_suppress( const bool suppress )
{
	bool current = !trace_activated;
	trace_activated = !suppress;
	return current;
}

bool is_trace_activated( void )
{
	return trace_activated;
}
void trace_open( const char *const path )
{
	trace_close();

	if( log_fp == NULL )
	{
		log_fp = fopen( (path != NULL) ? path : "log/benchmark.trace.txt" , "w" );
		if( log_fp != NULL )
			fprintf( log_fp , "# TRACE-SELFTEST: trace layer OK\n" );
	}
}

void trace_close( void )
{
	if( log_fp != NULL )
	{
		fclose( log_fp );
		log_fp = NULL;
	}
}

void _trace_fmt( const char *const fmt , ... )
{
	if( trace_activated )
	{
		va_list ap;

		if( log_fp == NULL )
			trace_open( NULL );
		if( log_fp == NULL )
			return;

		va_start( ap , fmt );
		vfprintf( log_fp , fmt , ap );
		va_end( ap );
		fflush( log_fp );
	}
}
