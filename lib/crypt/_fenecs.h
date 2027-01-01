/**
 *  PROJECT Shangri-La Network
 * @file _fenecs.h
 *   @brief Internal FENECS data information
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
#ifndef __FENECS_H_INCLUDED
#define __FENECS_H_INCLUDED

/*-------------------------------------------------------------------------------------		MACRO DEFINITION	*/
#define _SUCCESS_( fct  )			return_code( RCT_SUCCESS , RCL_CRYPT ,RCM_FENECS , fct , 0 )
#define _SUCCESSV_( fct , value )	return_code( RCT_SUCCESS , RCL_CRYPT ,RCM_FENECS , fct , value )
#define _ERROR_( fct , value )		return_code( RCT_ERROR ,  RCL_CRYPT ,RCM_FENECS , fct , value )
#define _WARNING_( fct , value )	return_code( RCT_WARNING , RCL_CRYPT ,RCM_FENECS , fct , value )
#define _INFO_( fct , value )       return_code( RCT_INFO , RCL_CRYPT ,RCM_FENECS , fct , value )

#define NOISE_ITERATIONS_PERMUTATION	5
#define NOISE_ITERATIONS_FEISTEL		5

#define FEISTEL_ROUND_SCALAR	0x00
#define FEISTEL_ROUND_SSE2		0x01
#define FEISTEL_ROUND_AVX		0x02	
#define FEISTEL_ROUND_AVX2		0x04	

#ifdef __cplusplus
extern "C" {
#endif
/*-------------------------------------------------------------------------------------		TYPES	*/
	struct _parameters_
	{
		uint32_t _rounding;				//	default 5 sec,  0 mean infinite

		uint32_t _dfs_part_dimin;		//	minimum dimension of the partition.
		uint32_t _dfs_part_dimax;		//	maximum dimension of the partition.
		uint8_t _dfs_part_rate;			//	percentage of the bytes affected by the swap

		uint8_t	_permutation_noise_iteration;	//the number of noise iteration per permutation (default NOISE_ITERATIONS_PERMUTATION)
		uint16_t _permutation_mask;		//	Mask to the maximum number of bytes of the 2 blocks (L and R) up to 512 bytes
		uint8_t _perm_rate;			    //	the estimated approximate percentage number of bit swapped - the number of bits swapped per bytes are radndom

		uint8_t	_feistel_noise_iteration;	//	Number of noise iteration before and after the feistel loop (default NOISE_ITERATIONS_FEISTEL)
		uint16_t _feistel_block_byte;		//	length in byte of the Left block of the feistel engine - 8, 16, 32 , 64, 128, 256 depending on the message length
		uint8_t _feistel_floor;			//	floor number of feistel loop correlated to the Fenecs type (default 4)
		uint8_t _feistel_cap;			//	cap number of feistel loop correlated to the Fenecs type (6, 8, or 12; disable via FENECS_FSTL_ACTIVATE flag)
		uint8_t _;			            //	alignment byte

		uint8_t _flags;					//	Contains the parameter flags: 

	};

	struct _FENECS_DRIVER_
	{
		uint16_t _type;
		uint8_t _;
		uint8_t _round_mode;			//	specify to use scalar, SSE2, AVX or AVX2 for the feistel loop
		uint64_t _crc;					//	preventing any tampering on the header through the key derivation
		struct _parameters_ _engine_params;		//	parameters of the cipher engine
		uint64_t _msg_len;						//	size of the original message in char or uint8_t
		/**
		 *  SHA-512 over the whole padded buffer (M || pad(pwd)). Function of the password AND the message.
		 *  Published in the header as the authenticator; consumed by the seed derivation, so altering it prevents deciphering.
		 *  NEVER the hash of the bare message (see _padding_process, F-4 closure).
		 */
		uint64_t _msg_hash[8];
		/**
		 *  Size of the encrypted buffer in units of _feistel_block_byte (NOT bytes). Buffer bytes = _data_len * _feistel_block_byte.
		 *  Includes the pad; the pad is always >= 1 block of bytes, see _padding_process.
		 */
		uint64_t _data_len;
		uint64_t *_data;
	};
#ifdef __cplusplus
}
#endif

#endif // __FENECS_H_INCLUDED
