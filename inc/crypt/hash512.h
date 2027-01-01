/**
 *  PROJECT Shangri-La Network
 * @file hash512.h
 *   @brief Compute SHA-512 hash of arbitrary-length data.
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
#ifndef HASH512_H_INCLUDED
#define HASH512_H_INCLUDED

#ifdef __cplusplus
extern "C" {
#endif
/*=====================================================================================	A.P.I.	*/
	/**
	 * @brief Compute SHA-512 of arbitrary-length data.
	 *
	 *  This is a full FIPS 180-4 SHA-512 implementation used by the FENECS cipher to generate 512-bit seeds for Trivium initialization.
	 *  It supports AVX2 and SSE2 message schedule expansion, selected at runtime via CPUID.
	 *
	 * @param triviumSeed  Output: 8 uint64_t (512-bit hash), caller-allocated.
	 * @param data         Input data to hash (may be NULL if size == 0).
	 * @param size         Number of bytes to hash.
	 *
	 * @note This function cannot fail it has no return code. All internal state is securely wiped before return.
	 * @note The output is big-endian (per SHA-512 spec). Callers that need little-endian must convert manually.
	 */
	DECLARE void APICALL hash_process512( uint64_t hash[8] , const char *data , size_t size );

#ifdef __cplusplus
}
#endif

#endif // __HASH_H_INCLUDED__
