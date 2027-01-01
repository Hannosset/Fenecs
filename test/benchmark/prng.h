/**
 *  PROJECT Shangri-La Network
 *    @file prng.h
 *   @brief Pseudorandom Number Generator interface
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
#ifndef __PRNG_INCLUDED__
#define __PRNG_INCLUDED__

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

#ifdef __cplusplus
extern "C" {
#endif
	void prng_seed( uint64_t seed );

	// Secure seed function
	void secure_seed();

	uint32_t prng_next();
	static inline uint64_t prng_next64( void )
	{
		uint64_t lo = prng_next();
		uint64_t hi = prng_next();
		return (hi << 32) | lo;
	}

	void fill_random( uint8_t *buf , size_t len );

	bool generate_balanced_input( uint8_t *text , size_t num_bytes );

#ifdef __cplusplus
}
#endif

#endif //	__PRNG_INCLUDED__