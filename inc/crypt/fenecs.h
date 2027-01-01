/**
 *  PROJECT Shangri-La Network
 *    @file fenecs.h
 *   @brief Feistel Network Cipher System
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
#ifndef __FENECS_H_INCLUDED__
#define __FENECS_H_INCLUDED__

 /*-------------------------------------------------------------------------------------	MACRO DEFINITION	*/
#define FENECS_VERSION		"v2.5 - 2026-12"

#define MASK_DEBUG	0

/*	Type value	*/
#define FENECS				0x0010	//	for Maximum security 
#define FENECS_LIGHT		0x0020	//	FENECS Fast for small data exchange, emails
#define FENECS_RT			0x0030	//	FENECS for real-time/chat

#define FNC_STATUS			0xf000
#define FNC_UNKNOWN			0x1000	//	the encrypted message is loaded externally, no verification have been done
#define FNC_VALID			0x2000	//	the message is a valid one
#define FNC_INVALID			0x4000	//	while decoding the message, the hash of the cleared message does not match the original message hash of the driver.
#define FNC_CRYPTED			0x8000

/*	IOCTL APC_CALLBACK_FUNCTION	*/
#define FNC_IOCTL_GET_LAST_ERRCODE			0		//	Get the last error code (uint64_t *)
#define FNC_IOCTL_GET_STATE					11		//	Get the state of the driver	-	(uint16_t *param)
#define FNC_IOCTL_GET_MSGLEN				12		//	get the original data length in bytes of the message	-	(size_t/uint64_t *param)
#define FNC_IOCTL_GET_DATALEN				13		//	get Number of feistel block bytes of the padded message -	(size_t/uint64_t *param)
#define FNC_IOCTL_GET_DRIVER_SIZE			14		//	size in byte of the FENECS object (excluding the encrypted message and its pointer) that will be serialized	-	(size_t/uint64_t *param)
#define FNC_IOCTL_GET_DATAPTR				20		//	get the pointer of the encrypted buffer	-	(void *param, where param points to a void *)
/*
 *	Hash of the padded message - function of the password and the message.
 *	Published in the header as the authenticator; used in the key derivation, so altering it prevents deciphering. A plaintext guess is testable only via a password search.
 */
#define FNC_IOCTL_GET_MAC					30	

#define FNC_IOCTL_GET_FLAGS					41		//	get the flags of the encoded message	-	(uint8_t *param)
#define FNC_IOCTL_SET_FLAGS					42		//	set the flags of the encoded message	-	(uint8_t *param)

#define FNC_IOCTL_GET_ROUNDING				100		//	get the temporal rounding in seconds	-	(uint32_t *param)
#define FNC_IOCTL_SET_ROUNDING				101		//	set the temporal rounding in seconds - param = 5 (default for FENECS_RT, 0 for FENECS/FENECS_LIGHT) - 0 for non-temporal key - (uint32_t *param)

#define FNC_IOCTL_SET_PERMUTATION_NOISE		322		//	(uint8_t *param) min value 5 - # of iterations of the side channel noise

#define FNC_IOCTL_GET_FEISTEL_BLK_SIZE		420		//	Size in byte of one element of the Feistel array - default 8 bytes = one uint64_t (uint16_t *param)
#define FNC_IOCTL_SET_FEISTEL_NOISE			422		//	(uint8_t *param) min value 5 - # of iterations of the side channel noise

#define FNC_IOCTL_GET_RD_PARAMS				500		//	return the end-user the  encoding parameters in the struct fenecs_rd_params

#define FENECS_FLAG_SIDE_CHANNEL			0x01	//	When set, side channel obfuscation is active - decreases performance
#define FENECS_MSG_DIFFUSION_ACTIVATE		0x02	//	Bitmask flag to activate diffusion on the message via fenecs_ioctl( handle, FNC_IOCTL_SET_FLAGS, &flags, sizeof(uint8_t) )
#define FENECS_PERM_ACTIVATE				0x04	//	Bitmask flag to activate permutation on the message via fenecs_ioctl( handle, FNC_IOCTL_SET_FLAGS, &flags, sizeof(uint8_t) )
#define FENECS_FSTL_ACTIVATE				0x08	//	Bitmask flag to activate the Feistel loop on the message via fenecs_ioctl( handle, FNC_IOCTL_SET_FLAGS, &flags, sizeof(uint8_t) )

 //	Smallest padded message envelope (and maximum Feistel half-block size: 256 bytes) managed by FENECS
#define FENECS_MIN_BLOCK	(32 * sizeof( uint64_t ))

#ifdef __cplusplus
extern "C" {
#endif

	/*-------------------------------------------------------------------------------------	TYPES	*/
	typedef const void *const HFENECS;

	/**
	 * \brief WHAT: structure containing the read-only parameters for the end-user
	 *  WHY: The end-user can draw its own stat - purely informational
	 */
	struct fenecs_rd_params
	{
		uint8_t diffusion_rate;			//	percentage of the bytes affected by the swap
		uint8_t permutation_rate;		//	the estimated approximate percentage number of bit swapped
		uint16_t feistel_block_byte;	//	length in byte of the Left block of the feistel engine - 8, 16, 32 , 64, 128, 256 depending on the message length
		uint8_t feistel_floor;			//	floor number of feistel loop correlated to the Fenecs type (default 4)
		uint8_t feistel_cap;			//	cap number of feistel loop correlated to the Fenecs type (6, 8, or 12; disable via FENECS_FSTL_ACTIVATE flag)
	};

	/*-------------------------------------------------------------------------------------	GLOBAL VARIABLE	*/
#if defined(MASK_DEBUG) && (MASK_DEBUG == 1)
	DECLARE void APICALL fd_mask_debug_open( const char *const fname );
	DECLARE void APICALL fd_mask_debug_close( void );
#endif

	/*=====================================================================================	A.P.I.	*/
	/*-------------------------------------------------------------------------------------	CONSTRUCTOR	*/
	/**
	 *	\brief creates a encryption handler using the FENECS encryption driver
	 *	\detail set the state of the driver to FNC_UNKNOWN; temporal decrypting validity rounding is set to 0 (infinite) for FENECS and FENECS_LIGHT, and 5 seconds for FENECS_RT
	 *	What: The Fenecs object content is only available to the Fenecs driver
	 *  why: create a default driver container allowing to tweak parameters before encrypting the data.
	 *	\param[in] type	specify the type of cipher mechanism to use.
	 *	\return	Handler of a FENECS object or NULL in case of failure
	 * 
	 *	get_fenecs_last_return_code()
	 * 
	 *	Function: RCFID_FENECS_CREATE
	 *	---------
	 * 
	 *	OS_MEMORY_ERR	-	unable to allocate memory for the FENECS header structure
	 *  INVALID_ARGUMENT	-	incorrect or unknown FENECS driver type
	 */
	DECLARE HFENECS APICALL fenecs_create( const uint32_t type );
	/**
	 *	\brief Opens a encryption handler using the FENECS encryption driver
	 *	\detail
	 *  after reading the data and if the object is correctly loaded, the status is set to FNC_CRYPTED | FNC_UNKNOWN as we are at this stage unable to access the password and decipher the object
	 *  What: The Fenecs 'object' content is loaded from a file support
	 *  why: Allow the end-user to acces directly the data from the file support
	 *	\param[in] fd	file descriptor containing a binary serialized Fenecs object - the position of the file descriptor must be pointing at the beginning of the Fenmces object.
	 *	\return	Handler of a FENECS object or NULL in case of failure
	 * 
	 *	get_fenecs_last_return_code()
	 * 
	 *	Function: RCFID_FENECS_FOPEN
	 *	---------
	 *	INVALID_SOURCE_ERR	-	unable to read the fenecs driver header or encrypted payload data
	 *	OS_MEMORY_ERR	-	unable to allocate memory for the FENECS payload buffer
	 *  OS_MEMORY_ERR + FENECS_DRIVER	-	unable to allocate memory for the driver structure
	 *	INVALID_ARGUMENT + FILE_HANDLE	- Invalid file handle
	 * 
	 *	Function: RCFID_VALIDATE_DRIVER
	 *	---------
	 *	INVALID_HANDLE_ERR	-	driver pointer invalid
	 *  INVALID_DATA_FORMAT	-	 the fenecs header type is tagged as INVALID 
	 *	INVALID_DATA_FORMAT + FENECS_TYPE	-	 the driver does not have a valid crypted data
	 *	INVALID_DATA_FORMAT + FENECS_CRC	-	Fenecs header corrupted
	 *	INVALID_LENGTH_ERR + FENECS_MSGLEN	-	correlation discrepencies between the message length and the data length
	 *	INVALID_LENGTH_ERR + FENECS_DATALEN	-	inconsistent data length 
	 *  INVALID_DATA_FORMAT + FENECS_MSGHASH	-	 message hash cannot 0 
	 *	INVALID_DATA_FORMAT + FENECS_FBB	-	 Feistel block bytes are not correlated with the message length 
	 *	UNABLE_TO_PROCEED_ERR	-	the FENECS appear to be crypted but its state is UNKNOWN
	 */
	DECLARE HFENECS APICALL fenecs_fopen( FILE *const fd );
	/**
	 *	\brief Opens a encryption handler using the FENECS encryption driver
	 *	\detail
	 *  after reading the data fromt he memory buffer and if the object is correctly loaded, the status is set to FNC_CRYPTED | FNC_UNKNOWN as we are at this stage unable to access the password and decipher the object
	 *	What: The Fenecs object content is loaded from a memory buffer - the buffer could for example have been received from the network
	 *  why: Allow to receive from socket communication an encrypted message and from it to derive a FENECS
	 *	\param[in] src	pointer to a binary serialized Fenecs object - the caller must guarantee 8-byte alignment of src
	 *	\return	Handler of a FENECS object or NULL in case of failure
	 * 
	 *	get_fenecs_last_return_code()
	 *
	 *	Function: RCFID_FENECS_OPEN
	 *	---------
	 *	INVALID_SOURCE_ERR	-	unable to read the fenecs driver header
	 *	OS_MEMORY_ERR	-	unable to allocate memory for the FENECS header structure
	 *	INVALID_SOURCE_ERR	-	 sourcve argument is NULL
	 *
	 *	Function: RCFID_VALIDATE_DRIVER
	 *	---------
	 *	INVALID_HANDLE_ERR	-	driver pointer invalid
	 *  INVALID_DATA_FORMAT	-	 the fenecs header type is tagged as INVALID
	 *	INVALID_DATA_FORMAT + FENECS_TYPE	-	 the driver does not have a valid crypted data
	 *	INVALID_DATA_FORMAT + FENECS_CRC	-	Fenecs header corrupted
	 *	INVALID_LENGTH_ERR + FENECS_MSGLEN	-	correlation discrepencies between the message length and the data length
	 *	INVALID_LENGTH_ERR + FENECS_DATALEN	-	inconsistent data length
	 *  INVALID_DATA_FORMAT + FENECS_MSGHASH	-	 message hash cannot 0
	 *	INVALID_DATA_FORMAT + FENECS_FBB	-	 Feistel block bytes are not correlated with the message length
	 *	UNABLE_TO_PROCEED_ERR	-	the FENECS appear to be crypted but its state is UNKNOWN
	 */
	DECLARE HFENECS APICALL fenecs_open( const void *const src );
	/*-------------------------------------------------------------------------------------	DESTRUCTOR - CLOSE	*/
	/**
	 *	\brief	deallocate and free the memory of the handle
	 *	\details
	 *  what: securely zeros and frees both the internal encrypted data buffer and the FENECS driver structure.
	 *	why: One driver, one usage, one time - once used or no longer needed, the object must be closed and wiped from memory.
	 *	\param[in,out] handle pointer to a handle of the FENECS structure, reset to NULL.
	 */
	DECLARE void APICALL fenecs_close( HFENECS *const RESTRICT handle );
	/*-------------------------------------------------------------------------------------	IOCTL	*/
	/**
	 *	\brief	access or specific parameters for the encryption - some parameters are not modifiable if the structure has already been ciphered
	 *	\details
	 *  what: the user may want to modify the complexity the encoding of the message 
	 *	why: allow the end-user to tweak encryption parameters before usage.
	 *	\param[in,out] fenecs handle to the FENECS object to query or configure
	 *	\param[in] ioctlfct ioctl function
	 *	\param[in,out]	param  pointer to a variable or buffer receiving/providing the parameter value
	 *	\param[in]	paramlen length in bytes of the buffer pointed to by param
	 *	\return RC_HANDLE with RCT_SUCCESS in case of success, or an error code
	 *
	 *	Function: RCFID_FENECS_IOCTL
	 *	---------
	 *	INVALID_HANDLE_ERR	-	invalid driver cfr. get_fenecs_last_return_code()
	 *	INVALID_DATAPTR_ERR	-	the param argument is NULL or paramlen does not match the expected parameter size
	 *	INVALID_LENGTH_ERR	-	paramlen is 0
	 *	UNABLE_TO_PROCEED_ERR + FENECS_TYPE	-	Unable to modify parameters as the driver status is FNC_UNKNOWN
	 *	INVALID_DATA_FORMAT + FENECS_TYPE - unable to continue with the IOCTL request as the request expecte a VALID driver
	 *	INVALID_ARGUMENT	-	 unknown ioctl() function call
	 * 
	 *	get_fenecs_last_return_code()
	 *
	 *	Function: RCFID_VALIDATE_DRIVER
	 *	---------
	 *	INVALID_HANDLE_ERR	-	driver pointer invalid
	 *  INVALID_DATA_FORMAT	-	 the fenecs header type is tagged as INVALID
	 *	INVALID_DATA_FORMAT + FENECS_TYPE	-	 the driver does not have a valid crypted data
	 *	INVALID_DATA_FORMAT + FENECS_CRC	-	Fenecs header corrupted
	 *	INVALID_LENGTH_ERR + FENECS_MSGLEN	-	correlation discrepencies between the message length and the data length
	 *	INVALID_LENGTH_ERR + FENECS_DATALEN	-	inconsistent data length
	 *  INVALID_DATA_FORMAT + FENECS_MSGHASH	-	 message hash cannot 0
	 *	INVALID_DATA_FORMAT + FENECS_FBB	-	 Feistel block bytes are not correlated with the message length
	 *	UNABLE_TO_PROCEED_ERR	-	the FENECS appear to be crypted but its state is UNKNOWN
	 */
	DECLARE RC_HANDLE APICALL fenecs_ioctl( HFENECS fenecs , uint32_t ioctlfct , void *param , const size_t paramlen );
	/*-------------------------------------------------------------------------------------	ACCESSOR - deode or serialize	*/
	/**
	 *	\brief	serialize the fenecs object on the file system - File writing the fenecs driver
	 *	\detail
	 *	the object is serialized only if the state is FNC_VALID
	 *	What: The fenecs object can be stored on a file support.
	 *  Why: serialzie the file on the file system - the object remains encrypted
	 *	\param[in] Fenecs Handle to the fenecs object
	 *	\param[in] fd	pointer to a file descriptor
	 *	\return SUCCESS in case of success or the error code
	 * 
	 *	Function: RCFID_FENECS_SERIALIZE_FILE
	 *	---------
	 *  INVALID_HANDLE_ERR	-	 handle cannot be NULL cfr get_fenecs_last_return_code()
	 *	INVALID_ARGUMENT + FILE_HANDLE	-	 file handle cannot be NULL 
	 *	CLIB_FAILURE_ERR + FENECS_DRIVER	-	OS error while writing the driver
	 *	INVALID_DATA_FORMAT + FENECS_TYPE	-	status of the fenecs indicates the data are invalid or corrupted 
	 *	CLIB_FAILURE_ERR	-	OS error while writing the encoded data.
	 * 
	 *	get_fenecs_last_return_code()
	 *
	 *	Function: RCFID_VALIDATE_DRIVER
	 *	---------
	 *	INVALID_HANDLE_ERR	-	driver pointer invalid
	 *  INVALID_DATA_FORMAT	-	 the fenecs header type is tagged as INVALID
	 *	INVALID_DATA_FORMAT + FENECS_TYPE	-	 the driver does not have a valid crypted data
	 *	INVALID_DATA_FORMAT + FENECS_CRC	-	Fenecs header corrupted
	 *	INVALID_LENGTH_ERR + FENECS_MSGLEN	-	correlation discrepencies between the message length and the data length
	 *	INVALID_LENGTH_ERR + FENECS_DATALEN	-	inconsistent data length
	 *  INVALID_DATA_FORMAT + FENECS_MSGHASH	-	 message hash cannot 0
	 *	INVALID_DATA_FORMAT + FENECS_FBB	-	 Feistel block bytes are not correlated with the message length
	 *	UNABLE_TO_PROCEED_ERR	-	the FENECS appear to be crypted but its state is UNKNOWN
	 */
	DECLARE RC_HANDLE APICALL fenecs_serialize_file( HFENECS fenecs , FILE *const fd );
	/**
	 *	\brief	serialize the fenecs object in memory
	 *	\detail
	 *	What: Allocates a contiguous memory buffer and serializes the FENECS header and encrypted payload into it.
	 *  Why: After encrypting a message, the user wants to send it over a network/communication channel as a byte stream.
	 *	\param[in] fenecs Handle to the fenecs object
	 *	\param[out] dest	pointer receiving the newly allocated binary serialization buffer (caller must free)
	 *	\param[out] destlen	pointer receiving the total byte length of the serialized buffer
	 *	\return RC_HANDLE with RCT_SUCCESS in case of success, or an error code
	 *
	 *	Function: RCFID_FENECS_SERIALIZE_BUFFER
	 *	---------
	 *  INVALID_HANDLE_ERR	-	 handle cannot be NULL cfr get_fenecs_last_return_code()
	 *	INVALID_BUFFERPTR_ERR	-	the dest pointer cannot be NULL
	 *	INVALID_DATAPTR_ERR	-	the destlen pointer cannot be NULL
	 *	NOTHING_TO_DO	-	serialization impossible as the message is not encrypted
	 *	OS_MEMORY_ERR	-	Unable to allocate the memory buffer to receive serialization of the FENECS
	 * 
	 *	get_fenecs_last_return_code()
	 *
	 *	Function: RCFID_VALIDATE_DRIVER
	 *	---------
	 *	INVALID_HANDLE_ERR	-	driver pointer invalid
	 *  INVALID_DATA_FORMAT	-	 the fenecs header type is tagged as INVALID
	 *	INVALID_DATA_FORMAT + FENECS_TYPE	-	 the driver does not have a valid crypted data
	 *	INVALID_DATA_FORMAT + FENECS_CRC	-	Fenecs header corrupted
	 *	INVALID_LENGTH_ERR + FENECS_MSGLEN	-	correlation discrepencies between the message length and the data length
	 *	INVALID_LENGTH_ERR + FENECS_DATALEN	-	inconsistent data length
	 *  INVALID_DATA_FORMAT + FENECS_MSGHASH	-	 message hash cannot 0
	 *	INVALID_DATA_FORMAT + FENECS_FBB	-	 Feistel block bytes are not correlated with the message length
	 *	UNABLE_TO_PROCEED_ERR	-	the FENECS appear to be crypted but its state is UNKNOWN
	 */
	DECLARE RC_HANDLE APICALL fenecs_serialize_buffer( HFENECS fenecs , void **const dest , size_t *const destlen );
	/*-------------------------------------------------------------------------------------	MODIFIER - encode	*/
    /**
	 *	\brief  The fenecs driver is reading an input text - the message will be automaticaly encrypted
	 *	\detail At the end of the function, the message is encoded and the state is set to FNC_VALID | FNC_CRYPTED
	 *	What: initialize a Fenecs object with a message to cipher triggering the immdiate ciphering of the data
     *	Why: encrypt a message
	 *	\param[in,out] Fenecs object to set the non ciphered text to
	 *	\param[in] pwd hash_process512 of the end-user's password
	 *	\param[in] src	a memory pointer of an original text
	 *	\param[in] len	length of the data to read from
	 *	\return SUCCESS in case of success or the error code
	 * 
	 *	Function: RCFID_FENECS_READ
	 *	---------
	 *  INVALID_HANDLE_ERR	-	 handle cannot be NULL cfr get_fenecs_last_return_code()
	 *	INVALID_ARGUMENT	-	pwd is a NULL ppointer
	 *	INVALID_BUFFERPTR_ERR	-	the input buffer cannot be NULL
	 *	INVALID_LENGTH_ERR	-	length cannot be 0 
	 *	NOTHING_TO_DO	-	message already encrypted
	 *	FCT_FAILED	-	error during the cipher.
	 *	FCT_FAILED + FENECS_PADDING - Unable to create a trivium instance for the padding
	 *	OS_MEMORY_ERR	-	 unable to allocate memory for the encoded data.
	 * 
	 *	get_fenecs_last_return_code()
	 *
	 *	Function: RCFID_VALIDATE_DRIVER
	 *	---------
	 *	INVALID_HANDLE_ERR	-	driver pointer invalid
	 *  INVALID_DATA_FORMAT	-	 the fenecs header type is tagged as INVALID
	 *	INVALID_DATA_FORMAT + FENECS_TYPE	-	 the driver does not have a valid crypted data
	 *	INVALID_DATA_FORMAT + FENECS_CRC	-	Fenecs header corrupted
	 *	INVALID_LENGTH_ERR + FENECS_MSGLEN	-	correlation discrepencies between the message length and the data length
	 *	INVALID_LENGTH_ERR + FENECS_DATALEN	-	inconsistent data length
	 *  INVALID_DATA_FORMAT + FENECS_MSGHASH	-	 message hash cannot 0
	 *	INVALID_DATA_FORMAT + FENECS_FBB	-	 Feistel block bytes are not correlated with the message length
	 *	UNABLE_TO_PROCEED_ERR	-	the FENECS appear to be crypted but its state is UNKNOWN
	 */
	DECLARE RC_HANDLE APICALL fenecs_read( HFENECS fenecs , const uint64_t pwd[8] , const void *const src , const size_t len );
	/**
	 *	\brief	decode the fenecs encrypted buffer - the FENECS handle is tagged as FNC_UNKNOWN after the decode of the object or FNC_INVALID in case of any error
	 *	\detail *	once the data are decoded, the driver validate the original ciphered data
	 *	What: The fenecs object can be stored in memory in order to be send for example on a network data communication.
	 *  Why: decrypt an encrypted message.
	 *  \param[in,out] fenecs object loaded with the encrypted data
	 *  \param[in] pwd	pointer to the 512-bit SHA-512 hash of the password (must not be NULL)
	 *  \param[out] dest	pointer receiving the deciphered buffer (ownership transfers to caller on success; caller must free)
	 *  \param[out] len pointer receiving the length in bytes of the decoded message
	 *	\return SUCCESS in case of success or the error code
	 * 
	 *	Function: RCFID_FENECS_WRITE
	 *	---------
	 *  INVALID_HANDLE_ERR	-	 handle cannot be NULL cfr get_fenecs_last_return_code()
	 *	INVALID_BUFFERPTR_ERR	- dest buffer cannot be NULL 
	 *	INVALID_ARGUMENT	-	pwd is a NULL ppointer
	 *	INVALID_LENGTH_ERR	-	the driver message length is 0, no message to recover
	 *	INVALID_DATAPTR_ERR	-	the encrypted data is NULL, nothing to cipher
	 * NOTHING_TO_DO	-	the message is not crypted - noithign to cipher
	 *	FCT_FAILED	-	error while during the cipher.
	 *	INVALID_OBJECT | FENECS_MSGHASH	-	the hash of the decoded data does not match the original message hash of the driver.
	 * 
	 *	get_fenecs_last_return_code()
	 *
	 *	Function: RCFID_VALIDATE_DRIVER
	 *	---------
	 *	INVALID_HANDLE_ERR	-	driver pointer invalid
	 *  INVALID_DATA_FORMAT	-	 the fenecs header type is tagged as INVALID
	 *	INVALID_DATA_FORMAT + FENECS_TYPE	-	 the driver does not have a valid crypted data
	 *	INVALID_DATA_FORMAT + FENECS_CRC	-	Fenecs header corrupted
	 *	INVALID_LENGTH_ERR + FENECS_MSGLEN	-	correlation discrepencies between the message length and the data length
	 *	INVALID_LENGTH_ERR + FENECS_DATALEN	-	inconsistent data length
	 *  INVALID_DATA_FORMAT + FENECS_MSGHASH	-	 message hash cannot 0
	 *	INVALID_DATA_FORMAT + FENECS_FBB	-	 Feistel block bytes are not correlated with the message length
	 *	UNABLE_TO_PROCEED_ERR	-	the FENECS appear to be crypted but its state is UNKNOWN
	 */
	DECLARE RC_HANDLE APICALL fenecs_write( HFENECS fenecs , const uint64_t pwd[8] , void **const dest , size_t *const len );

	DECLARE RC_HANDLE APICALL get_fenecs_last_return_code( void );

	/**
	 * @brief Free the memory allcated by the dll
	 * @param ptr pointer of a decrypted or deserialized buffer
	 * @return  -
	 */
	DECLARE void APICALL fenecs_free( const void **const ptr );

	/*-------------------------------------------------------------------------------------		INLINES	*/
	/**
	 * \brief WHAT: compute the Feistel half-block size (_feistel_block_byte) in bytes based on the padded data size
	 *  WHY: determines the L/R block granularity for the Feistel network and is used for validation and cryptanalysis.
	 */
	static inline size_t get_feistel_block_byte( const size_t destlen )
	{
		if( destlen < ((4 * 1024) - 2 * sizeof( uint64_t )) )
			return sizeof( uint64_t );
		else if( destlen < ((16 * 1024) - 4 * sizeof( uint64_t ) ) )
		return  2 * sizeof( uint64_t );
		else if( destlen < ((64 * 1024) - 8 * sizeof( uint64_t ) ) )
		return  4 * sizeof( uint64_t );
		else if( destlen < ((256 * 1024) - 16 * sizeof( uint64_t ) ) )
		return  8 * sizeof( uint64_t );
		else if( destlen < ((1024 * 1024) - 32 * sizeof( uint64_t ) ) )
		return  16 * sizeof( uint64_t );
		else
			return FENECS_MIN_BLOCK;
	}

#ifdef __cplusplus
}
#endif

#endif
