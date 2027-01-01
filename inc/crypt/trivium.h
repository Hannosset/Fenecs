/**
 *  PROJECT Shangri-La Network
 * @file trivium.h
 *   @brief Standard trivium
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
#ifndef __TRIVIUM_H_INCLUDED__
#define __TRIVIUM_H_INCLUDED__

/*-------------------------------------------------------------------------------------	MACRO DEFINITION	*/

#ifdef __cplusplus
extern "C" {
#endif
/*-------------------------------------------------------------------------------------	TYPES	*/
typedef const void *const TRIVIUM_HANDLE;

/*=====================================================================================	A.P.I.	*/
/**
 *	\brief Creates a handle accessing the trivium
 *	\note the trivium is initialize with zero values.
 *	\return Handle to a trivium stream or NULL
 */
DECLARE TRIVIUM_HANDLE APICALL trvm_open( void );
/**
 *  \brief  compute the trivium seed over 288 bits (9 x 32 bits) from a buffer.
 *	What: Generate a password from a 512 bit user key hash and a message hash which can be NULL.
 *  the rounding is the timestamp preventing any golden ticket and specifies the validity time in milliseconds If the rounding is UINT64_MAX, no time rounding is made and the long value is set to 0.
 *	The fucntion to generate the hash is straight:
 *  The userkey is provided as a 512 bits hash The original message hash over 512 bits The number of seconds rounded.
 *	The derivation is two standard SHA-256 calls over a 1152-bit derivation input (inner = userkey[8] || msghash[8] || partition_id || roundingsec), domain-separated:
 *  the first call consumes inner directly; the second consumes 0x01 || crc64 || inner (153 bytes).
 *  The two digests jointly form the 288-bit seed. No custom compression function is used.
 *  Security note: recovering the seed does not reveal the user password (SHA-256 preimage resistance), but the password's own entropy remains the ceiling of the construction:
 *  \note this seed will be used to generate keys for the Fenec encryption algorithm
 *  \param userkey    hash of the password
 *  \param  msghash		hash of the message.
 *  \param  crc64		CRC64 of the key parameters.
 *  \param  partition_id		partition ID processing the message
 *  \param  roundingsec		temporal parameter
 *	\return Handle to a trivium stream or NULL
 */
TRIVIUM_HANDLE APICALL trvm_create_pwd( const uint64_t userkey[8] , const uint64_t msghash[8] , const uint64_t crc64 , const uint64_t partition_id , const uint64_t roundingsec );
/**
 *	\brief	closes the trivium stream
 */
DECLARE void APICALL trvm_close( TRIVIUM_HANDLE *const RESTRICT handle );
/**
 *	\brief initialize or seed the trivium
 *	\param aptr	Pointer to the array of elements to be written, converted to a const void *const - for the Trivium , the ptr is an array to 9 uint32_t
 *	\param handle	Pointer to a TRIVIUM_HANDLE object that specifies an output stream.
 *	\return SUCCESS with the total number of elements successfully written is returned.
 */
DECLARE RC_HANDLE APICALL trvm_write( TRIVIUM_HANDLE RESTRICT handle , const void *const RESTRICT aptr );
/**
 *	\brief shift to the next bits
 *	\return SUCCESS if handle valid.
 */
DECLARE RC_HANDLE APICALL trvm_flush(  TRIVIUM_HANDLE RESTRICT handle , const size_t nrbits );
/**
 *	\brief Reads an array of count elements, each one with a size of size bits, from the stream and stores them in the block of memory specified by ptr
 *	\param handle	Pointer to a TRIVIUM_HANDLE object that specifies an output stream.
 *	\param count	Number of bits to read. count <= size / 8
 *	\param[out] ptr	Pointer to the array of elements to be written, converted to a const void *const
 *	\return SUCCESS with the total number of elements (bits) successfully read is returned.
 */
DECLARE RC_HANDLE APICALL trvm_read(  TRIVIUM_HANDLE RESTRICT handle, const size_t count , void *const RESTRICT ptr );

#ifdef __cplusplus
}
#endif

#endif // __TRIVIUM_H_INCLUDED__
