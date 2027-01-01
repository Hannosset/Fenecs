/**
 *  PROJECT Shangri-La Network
 * @file hash256.h
 *   @brief Compute SHA-256 hash of arbitrary-length data.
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
#ifndef HASH256_H_INCLUDED
#define HASH256_H_INCLUDED

#ifdef __cplusplus
extern "C" {
#endif
	/*=====================================================================================	A.P.I.	*/
	DECLARE void APICALL hash_process256( uint8_t out[32] , const void *const data , const size_t len );

#ifdef __cplusplus
}
#endif

#endif // HASH256_H_INCLUDED
