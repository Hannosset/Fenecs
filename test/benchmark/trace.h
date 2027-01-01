/**
 *  PROJECT Shangri-La Network
 *    @file trace.h
 *   @brief log trace 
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
#ifndef _TRACE_H_INCLUDED__
#define _TRACE_H_INCLUDED__

#define _LOGTRACE	1

#if _LOGTRACE == 1
#	define trace_fmt	_trace_fmt
#else
#	define trace_fmt	//
#endif

#ifdef __cplusplus
extern "C" {
#endif

	void trace_open( const char *const filename );   /* "w", truncated once per run */
	void trace_close( void );
	void _trace_fmt( const char *const fmt , ... );
	bool trace_suppress( const bool suppress );
	bool is_trace_activated( void );


#ifdef __cplusplus
}
#endif

#endif	//	_TRACE_H_INCLUDED__