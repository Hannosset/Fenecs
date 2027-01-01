/**
 *  PROJECT Shangri-La Network
 *    @file avx.h
 *   @brief Interfaces to decide if a AVX or SSE call can be used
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
#ifndef __AVX_H_INCLUDED__
#define	__AVX_H_INCLUDED__
/*-------------------------------------------------------------------------------------		AVX INLINES	*/
/* AVX requires 32-byte alignment for best performance */
#define CACHE_LINE_SIZE	64
#define AVX_ALIGNMENT	32


DECLARE bool APICALL _supportsAVX2( void );
DECLARE bool APICALL _supportsAVX( void );
DECLARE bool APICALL _supportsSSE2( void );

#endif	//	__AVX_H_INCLUDED__
