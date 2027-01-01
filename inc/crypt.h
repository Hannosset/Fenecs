/**
 *  PROJECT Shangri-La Network
 * @file crypt.h
 *   @brief Common cypher header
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
#ifndef	_SECURITY_H_INCLUDED__
#define _SECURITY_H_INCLUDED__

#if defined CRYPT_EXPORTS
#include "./xc.h"
#endif

#ifdef _MSC_VER
#	ifdef APICALL
#		undef	APICALL
#	endif
#	if defined CRYPT_EXPORTS || FENECS_EXPORTS
#		define APICALL __declspec(dllexport)
#	elif _LIBRARY
#		define APICALL /**/
#	elif FENECS_IMPORTS
#		define APICALL __declspec(dllimport)
#		ifdef _DEBUG
#			pragma comment( lib , "fenecsd.lib" )
#		else
#			pragma comment( lib , "fenecs.lib" )
#		endif
#	else
#		define APICALL __declspec(dllimport)
#		ifdef _DEBUG
#			pragma comment( lib , "cryptd.lib" )
#		else
#			pragma comment( lib , "crypt.lib" )
#		endif
#	endif
#endif // _MSC_VER

#include "cstdhdr.h"

#if defined CRYPT_EXPORTS
#include "./xc.h"
#include "./crypt/LFSR.h"
#include "./crypt/rsa.h"
#endif

#include "./crypt/avx.h"
#include "./crypt/hash256.h"
#include "./crypt/hash512.h"
#include "./crypt/trivium.h"
#include "./crypt/fenecs.h"
#include "./crypt/crc64.h"

#endif	//	_SECURITY_H_INCLUDED__
