/**
 *  PROJECT Shangri-La Network
 *    @file fenecs_API.c
 *   @brief FENECS API implementation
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
#include "crypt.h"

#include "_fenecs.h"

 /*-------------------------------------------------------------------------------------		MACRO DEFINITION	*/

 /*-------------------------------------------------------------------------------------		LOCAL VARIABLES	*/
static TLS RC_HANDLE _fenecs_threadLastError = 0;
/**
 *	\brief record a last error code.
 * \param code	error code to remember; can be 0 to reset.
 */
static inline void _set_last_return_code( RC_HANDLE code )
{
	_fenecs_threadLastError = code;
#ifndef FENECS_EXPORTS
	set_last_return_code( code );
#endif
}
/*-------------------------------------------------------------------------------------		FUNCTION PROTOTYPES	*/
TRIVIUM_HANDLE trvm_create_pwd( const uint64_t userkey[8] , const uint64_t msghash[8] , const uint64_t crc64 , const uint64_t partition_id , const uint64_t roundingsec );
bool _fenecs_process( struct _FENECS_DRIVER_ *const RESTRICT driver , const uint64_t pwd[8] , const uint64_t crc );

/*-------------------------------------------------------------------------------------		LOCAL METHODS	*/
static inline size_t _adjust_destlen( const size_t srcdestlen )
{
	//	Get the Deistel Block Bytes size taking a possible padding into account.
	const size_t lrbb = 2 * get_feistel_block_byte( srcdestlen );
	//	Round up the size to the LRBB (of Feistel vector size)  and count it in number of FBB
	const size_t destlen = lrbb * ((MAX( 256 , srcdestlen ) + (lrbb - 1)) / lrbb);
	//	If the source is a multiple of LRBB, increase the size of the source of 1 to force a padding.
	if( destlen == srcdestlen )
		return destlen + 1;
	return destlen;
}
/**
 *	Confirm the driver information are consistent
 */
static inline RC_HANDLE _driver_validate( const struct _FENECS_DRIVER_ *const driver )
{
	RC_HANDLE rc = _SUCCESS_( 0 );
	uint64_t zeroh[8] = { 0 };

	if( driver == NULL )
		rc = _ERROR_( RCFID_VALIDATE_DRIVER , INVALID_HANDLE_ERR );
	else if( (driver->_type & FNC_INVALID) == FNC_INVALID )
		rc = _ERROR_( RCFID_VALIDATE_DRIVER , INVALID_DATA_FORMAT );
	else if( (driver->_type & 0x0ff) != FENECS && (driver->_type & 0x0ff) != FENECS_LIGHT && (driver->_type & 0x0ff) != FENECS_RT )
		rc = _ERROR_( RCFID_VALIDATE_DRIVER , INVALID_DATA_FORMAT + FENECS_TYPE );
	else
	{
		struct _FENECS_DRIVER_ drv = { 0 };
		memcpy( &drv , driver , sizeof( drv ) - sizeof( driver->_data ) );
		drv._crc = 0;
		/**
		 *  CRC = corruption detection, not authentication if the end-user recompute a CRC after altering the header, the result is unexpected with potential crash
		 */
		const uint64_t crc = crc64( &drv , sizeof( drv ) - sizeof( driver->_data ) );
		if( crc != driver->_crc )
			rc = _ERROR_( RCFID_VALIDATE_DRIVER , INVALID_DATA_FORMAT + FENECS_CRC );
		else if( (driver->_type & FNC_UNKNOWN) != FNC_UNKNOWN )
		{
			if( driver->_msg_len == 0 )
				rc = _ERROR_( RCFID_VALIDATE_DRIVER , INVALID_LENGTH_ERR + FENECS_MSGLEN );
			/**
			 *  Pad is >= 1 by construction, so the invariant is strict: msg_len < data_len * fbb.
			 *  A legacy container with zero padding fails this check instead of reaching the hash verification with a bare-message hash.
			 */
			else if( driver->_msg_len >= (uint64_t)driver->_data_len * driver->_engine_params._feistel_block_byte )
				rc = _ERROR_( RCFID_VALIDATE_DRIVER , INVALID_LENGTH_ERR + FENECS_DATALEN );
			else if( _memcmp_hash( driver->_msg_hash , zeroh ) == 0 )
				rc = _ERROR_( RCFID_VALIDATE_DRIVER , INVALID_DATA_FORMAT + FENECS_MSGHASH );
			else if( driver->_engine_params._feistel_block_byte != get_feistel_block_byte( _adjust_destlen( (size_t)driver->_msg_len ) ) )
				rc = _ERROR_( RCFID_VALIDATE_DRIVER , INVALID_DATA_FORMAT + FENECS_FBB );
		}
		else if( (driver->_type & FNC_CRYPTED) == 0 && (driver->_data != NULL || driver->_data_len != 0 || driver->_msg_len != 0) )
			rc = _ERROR_( RCFID_VALIDATE_DRIVER , UNABLE_TO_PROCEED_ERR );
	}

	_set_last_return_code( rc );
	return rc;
}
static inline struct _FENECS_DRIVER_ *const _driver__open( HFENECS fenecs )
{
	struct _FENECS_DRIVER_ *const driver = (struct _FENECS_DRIVER_ *)fenecs;
	RC_HANDLE rc = _driver_validate( driver );
	if( RC_SUCCESS( rc ) )
		return driver;
	_set_last_return_code( rc );
	return NULL;
}
static inline void _feistel_function_init( struct _FENECS_DRIVER_ *const RESTRICT driver )
{
	/**
	 *  Select vectorization path once
	 */
	if( _supportsAVX2() )
		driver->_round_mode = FEISTEL_ROUND_AVX2 | FEISTEL_ROUND_AVX | FEISTEL_ROUND_SSE2;
	else if( _supportsAVX() )
		driver->_round_mode = FEISTEL_ROUND_AVX | FEISTEL_ROUND_SSE2;
	else if( _supportsSSE2() )
		driver->_round_mode = FEISTEL_ROUND_SSE2;
	else
		driver->_round_mode = FEISTEL_ROUND_SCALAR;
}
static inline void _set_model_parameters( struct _FENECS_DRIVER_ *driver )
{
	driver->_engine_params._feistel_block_byte = 8;				//	default but will be adapted when the message is encrypted.
	/**
	 *  diffusion are function of the the message length. At least 85% of blocks should be in different positions than their original location.
	 */

	 /**
	  *  Floor of the feistel loop
	  */
	driver->_engine_params._feistel_floor = 4;
	driver->_engine_params._flags = FENECS_MSG_DIFFUSION_ACTIVATE | FENECS_PERM_ACTIVATE | FENECS_FSTL_ACTIVATE;

	if( (driver->_type & 0x0fff) == FENECS )
	{
		driver->_engine_params._rounding = 0;
		driver->_engine_params._dfs_part_rate = 95;
		driver->_engine_params._perm_rate = 65;			//	percentage of message bytes to touch; each swap affects two bytes, hence the /200 in _fenecs_process
		driver->_engine_params._feistel_cap = 12;
		driver->_engine_params._permutation_noise_iteration = NOISE_ITERATIONS_PERMUTATION;
		driver->_engine_params._feistel_noise_iteration = NOISE_ITERATIONS_FEISTEL;
		driver->_engine_params._flags |= FENECS_FLAG_SIDE_CHANNEL;
	}
	else if( (driver->_type & 0x0fff) == FENECS_LIGHT )
	{
		driver->_engine_params._rounding = 0;
		driver->_engine_params._dfs_part_rate = 95;
		driver->_engine_params._perm_rate = 40;
		driver->_engine_params._feistel_cap = 8;
		driver->_engine_params._permutation_noise_iteration = NOISE_ITERATIONS_PERMUTATION / 2;
		driver->_engine_params._feistel_noise_iteration = NOISE_ITERATIONS_FEISTEL / 2;
	}
	else if( (driver->_type & 0x0fff) == FENECS_RT )
	{
		driver->_engine_params._rounding = 5;
		driver->_engine_params._dfs_part_rate = 50;
		driver->_engine_params._perm_rate = 40;
		driver->_engine_params._feistel_cap = 6;
		driver->_engine_params._permutation_noise_iteration = 1;
		driver->_engine_params._feistel_noise_iteration = 1;
	}
}
/**
 *  sets the fbb and the permutation bitmask. Adapt the dimension of the L and R data of the feistel loop according to the size of the data.
 * ```
 *  # Bytes		# KB	# MB	# uint64_t	_feistel_block_byte	L + R	#bits
 *  1,024			1		0		1			8					16		128
 *  4,096			4		0		2			16					32		256
 *  16,384			16		0		4			32					64		512
 *  65,536			64		0		8			64					128		1024
 *  262,144			256		0		16			128					256		2048
 *  1,048,576		1024	1		32			256					512		4096
 * ```
*/
static inline void _set_fbb_from_size( struct _FENECS_DRIVER_ *const RESTRICT driver , const size_t destlen )
{
	driver->_engine_params._feistel_block_byte = (uint16_t)get_feistel_block_byte( destlen );
	if( destlen < 1024 )
	{
		driver->_engine_params._permutation_mask = 0x0f;	//	the Feistel Block is 8 bytes (2 * uint64_t)	[0, 15] 
		driver->_engine_params._dfs_part_dimin = 16;
		driver->_engine_params._dfs_part_dimax = 64;
	}
	else if( destlen < 4 * 1024 )
	{
		driver->_engine_params._permutation_mask = 0x0f;	//	the Feistel Block is 8 bytes (2 * uint64_t)	[0, 15] 
		driver->_engine_params._dfs_part_dimin = 64;
		driver->_engine_params._dfs_part_dimax = 256;
	}
	else if( destlen < 16 * 1024 )
	{
		driver->_engine_params._permutation_mask = 0x1f;	//	32 bytes (2 * 16 bytes)	[0, 31] 
		driver->_engine_params._dfs_part_dimin = 256;
		driver->_engine_params._dfs_part_dimax = 1024;
	}
	else if( destlen < 64 * 1024 )
	{
		driver->_engine_params._permutation_mask = 0x3f;	//	64 bytes
		driver->_engine_params._dfs_part_dimin = 1024;
		driver->_engine_params._dfs_part_dimax = 4 * 1024;
	}
	else if( destlen < 256 * 1024 )
	{
		driver->_engine_params._permutation_mask = 0x7f;	//	128 bytes
		driver->_engine_params._dfs_part_dimin = 4 * 1024;
		driver->_engine_params._dfs_part_dimax = 16 * 1024;
	}
	else if( destlen < 1024 * 1024 )
	{
		driver->_engine_params._permutation_mask = 0xff;	//	256 bytes
		driver->_engine_params._dfs_part_dimin = 16 * 1024;
		driver->_engine_params._dfs_part_dimax = 64 * 1024;
	}
	else if( destlen < (size_t)1024 * 1024 * 1024 )
	{
		driver->_engine_params._permutation_mask = 0x1ff;	//	512 bytes
		driver->_engine_params._dfs_part_dimin = 64 * 1024;
		driver->_engine_params._dfs_part_dimax = 256 * 1024;
	}
	else
	{
		driver->_engine_params._permutation_mask = 0x1ff;	//	512 bytes
		driver->_engine_params._dfs_part_dimin = 256 * 1024;
		driver->_engine_params._dfs_part_dimax = 1024 * 1024;
	}
	assert( driver->_engine_params._dfs_part_dimax * driver->_engine_params._dfs_part_rate > 200 );
}
/**
 *  The pad stream comes from a dedicated Trivium instance initialized with (pwd, SHA-512(pwd), 0, 0, 1):
 *	keyed by the password alone, independent of the message content, pad_len = total - msg_len is guaranteed to lie in [1, 2*fbb] by _adjust_destlen (the +1 rule forces pad >= 1 for MIN_BLOCK-aligned messages;
 *  inputs below MIN_BLOCK fill a 256-byte envelope).
 *  The guard is therefore defensive only; pad_len == 0 cannot occur for a correctly sized driver.
 *  Consequence: because roundingsec = 1 is hard-wired (NOT the driver's profile rounding), two messages sealed under the same password within the same 1-second bucket share the same pad prefix; sealed in different seconds, the pad differs —
 *	and with it the header hash, which is taken over the whole padded buffer in the caller and therefore binds the pad bytes.
 *  Confirming a plaintext guess without the password still costs a full password search per guess.
 *  On failure to create the pad generator, the region is zeroed (Rule 1: no uninitialized bytes reach the engine; the caller already zeroed the buffer,
 *  so this is defense in depth) and false is returned, aborting the seal — a constant zero pad would be a visible plaintext suffix.
 *	\return true on success; false if the pad Trivium could not be created (caller reports FCT_FAILED + FENECS_PADDING and destroys the driver).
 */
static inline bool _padding_process( struct _FENECS_DRIVER_ *const RESTRICT driver , const uint64_t pwd[8] )
{
	bool ans = true;
	const size_t total = driver->_data_len * driver->_engine_params._feistel_block_byte;
	const size_t pad_len = total - driver->_msg_len;

	if( pad_len > 0 )
	{
		uint8_t *ptr = ((uint8_t *)driver->_data) + driver->_msg_len;
		uint64_t hh[8] = { 0 };
		hash_process512( hh , (const char *)&pwd[0] , sizeof( hh ) );

		TRIVIUM_HANDLE trivium = trvm_create_pwd( pwd , hh , 0 , 0 , 1 );
		if( trivium != NULL )
		{
			trvm_read( trivium , pad_len * 8 , ptr );
			trvm_close( &trivium );
		}
		else
		{
			memset( ptr , 0 , pad_len );	/* Rule 1: no uninitialized bytes reach the engine */
			ans = false;
		}
	}
	return ans;
}
/*=====================================================================================	A.P.I.	*/
/**
 *	\brief	Retrieve the last FENECS return code recorded on the current thread (does not reset it)
 *	\return last return code
 */
RC_HANDLE APICALL get_fenecs_last_return_code( void )
{
	return _fenecs_threadLastError;
}
void APICALL fenecs_free( const void **const ptr )
{
	if( ptr != NULL && *ptr != NULL )
	{
		free( (void *)*ptr );
		*ptr = NULL;
	}
}
/*-------------------------------------------------------------------------------------	CONSTRUCTOR - OPEN	*/
HFENECS APICALL fenecs_create( const uint32_t type )
{
	struct _FENECS_DRIVER_ *driver = NULL;

	if( type == FENECS || type == FENECS_LIGHT || type == FENECS_RT )
	{
		driver = (struct _FENECS_DRIVER_ *)calloc( 1 , sizeof( struct _FENECS_DRIVER_ ) );
		if( driver != NULL )
		{
			driver->_type = (type & ~FNC_STATUS) | FNC_UNKNOWN;

			_set_model_parameters( driver );
			_feistel_function_init( driver );
			driver->_crc = 0;
			driver->_crc = crc64( driver , sizeof( struct _FENECS_DRIVER_ ) - sizeof( driver->_data ) );
		}
		else
			_set_last_return_code( _ERROR_( RCFID_FENECS_CREATE , OS_MEMORY_ERR ) );
	}
	else
		_set_last_return_code( _ERROR_( RCFID_FENECS_CREATE , INVALID_ARGUMENT ) );

	return (HFENECS)driver;
}
HFENECS APICALL fenecs_fopen( FILE *const fd )
{
	struct _FENECS_DRIVER_ *driver = NULL;
	if( fd != NULL )
	{
		struct _FENECS_DRIVER_ drv = { 0 };
		const size_t len = sizeof( struct _FENECS_DRIVER_ ) - sizeof( uint64_t * );
		const size_t flenread = fread( &(drv._type) , 1 , len , fd );
		if( flenread != len )
		{
			_set_last_return_code( _ERROR_( RCFID_FENECS_FOPEN , INVALID_SOURCE_ERR ) );
			return NULL;
		}
		/**
		 *  Validate the header before reading the data
		 */
		RC_HANDLE rc = 0;
		if( RC_SUCCESS( rc = _driver_validate( &drv ) ) )
		{
			drv._data = (uint64_t *)calloc( drv._engine_params._feistel_block_byte , drv._data_len );
			if( drv._data != NULL )
			{
				if( fread( drv._data , drv._engine_params._feistel_block_byte , drv._data_len , fd ) == drv._data_len )
				{
					driver = (struct _FENECS_DRIVER_ *)calloc( 1 , sizeof( struct _FENECS_DRIVER_ ) );
					if( driver != NULL )
					{
						memcpy( driver , &drv , sizeof( drv ) );
						_feistel_function_init( driver );

						uint64_t zeroh[8] = { 0 };
						if( _memcmp_hash( driver->_msg_hash , zeroh ) == 0 )
							driver->_type = (driver->_type & ~FNC_VALID) | FNC_UNKNOWN;
						else
							driver->_type = (driver->_type & ~FNC_VALID) | FNC_CRYPTED | FNC_UNKNOWN;

						driver->_crc = 0;
						driver->_crc = crc64( driver , sizeof( struct _FENECS_DRIVER_ ) - sizeof( driver->_data ) );
						rc = _SUCCESS_( RCFID_FENECS_FOPEN );
					}
					else
					{
						secure_zero_memory( drv._data , drv._data_len * drv._engine_params._feistel_block_byte );
						free( drv._data );
						rc = _ERROR_( RCFID_FENECS_FOPEN , OS_MEMORY_ERR + FENECS_DRIVER );
					}
				}
				else
				{
					secure_zero_memory( drv._data , drv._data_len * drv._engine_params._feistel_block_byte );
					free( drv._data );
					rc = _ERROR_( RCFID_FENECS_FOPEN , INVALID_SOURCE_ERR );
				}
			}
			else
				rc = _ERROR_( RCFID_FENECS_FOPEN , OS_MEMORY_ERR );
		}
		/**
		 *  Validate the driver is coherent and valid before allowing any user to launch processing
		 */
		if( RC_SUCCESS( rc ) )
			rc = _driver_validate( driver );

		if( !RC_SUCCESS( rc ) )
		{
			_set_last_return_code( rc );
			fenecs_close( (HFENECS *const)&driver );
		}
	}
	else
		_set_last_return_code( _ERROR_( RCFID_FENECS_FOPEN , INVALID_ARGUMENT + FILE_HANDLE ) );

	return (HFENECS)driver;
}
HFENECS APICALL fenecs_open( const void *const src )
{
	struct _FENECS_DRIVER_ *driver = NULL;

	if( src != NULL )
	{
		RC_HANDLE rc = 0;
		struct _FENECS_DRIVER_  drv = { 0 };
		memcpy( &drv , src , sizeof( struct _FENECS_DRIVER_ ) - sizeof( uint64_t * ) );
		if( RC_SUCCESS( rc = _driver_validate( &drv ) ) )
		{
			uint64_t *dataptr = (uint64_t *)calloc( drv._engine_params._feistel_block_byte , drv._data_len );
			if( dataptr != NULL )
			{
				const uint8_t *const ptr = src;
				/**
				 *  memcpy( dataptr , drv->_data , drv->_data_len * drv->_feistel_block_byte );
				 */
				memcpy( dataptr , &ptr[sizeof( struct _FENECS_DRIVER_ ) - sizeof( uint64_t * )] , drv._data_len * drv._engine_params._feistel_block_byte );
				driver = (struct _FENECS_DRIVER_ *)calloc( 1 , sizeof( struct _FENECS_DRIVER_ ) );
				if( driver != NULL )
				{
					memcpy( driver , src , sizeof( struct _FENECS_DRIVER_ ) - sizeof( uint64_t * ) );
					driver->_data = dataptr;
					_feistel_function_init( driver );

					uint64_t zeroh[8] = { 0 };
					if( _memcmp_hash( driver->_msg_hash , zeroh ) == 0 )
						driver->_type = (driver->_type & ~FNC_VALID) | FNC_UNKNOWN;
					else
					{
						/**
						 *  _msg_hash is non-zero
						 */
						driver->_type = (driver->_type & ~FNC_VALID) | FNC_CRYPTED | FNC_UNKNOWN;
					}
					rc = _SUCCESS_( RCFID_FENECS_OPEN );
				}
				else
				{
					secure_zero_memory( dataptr , drv._engine_params._feistel_block_byte * drv._data_len );
					free( dataptr );
					rc = _ERROR_( RCFID_FENECS_OPEN , OS_MEMORY_ERR + FENECS_DRIVER ) ;
				}
			}
			else
				rc = _ERROR_( RCFID_FENECS_OPEN , OS_MEMORY_ERR ) ;
			if( driver != NULL )
			{
				driver->_crc = 0;
				driver->_crc = crc64( driver , sizeof( struct _FENECS_DRIVER_ ) - sizeof( driver->_data ) );
			}
		}
		/**
		 *  Validate the drive is coherent and valid before allowing any user to launch processing
		 */
		if( RC_SUCCESS( rc ) )
			rc = _driver_validate( driver );
		if( !RC_SUCCESS( rc ) )
		{
			_set_last_return_code( rc );
			fenecs_close( (HFENECS *const)&driver );
		}
	}
	else
		_set_last_return_code( _ERROR_( RCFID_FENECS_OPEN , INVALID_SOURCE_ERR ) );

	return driver;
}
/*-------------------------------------------------------------------------------------	DESTRUCTOR - CLOSE	*/
void APICALL fenecs_close( HFENECS *const RESTRICT handle )
{
	if( handle != NULL && *handle != NULL )
	{
		struct _FENECS_DRIVER_ *driver = (struct _FENECS_DRIVER_ *)(*handle);
		if( driver->_data != NULL )
		{
			if( driver->_data_len > 0 )
				secure_zero_memory( driver->_data , driver->_engine_params._feistel_block_byte * driver->_data_len );
			free( driver->_data );	//	the pointer will be zeroed when the driver is erased
		}
		secure_zero_memory( driver , sizeof( struct _FENECS_DRIVER_ ) );
		free( driver );
		*(void **)handle = NULL;
	}
}
/*-------------------------------------------------------------------------------------	IOCTL	*/
RC_HANDLE APICALL fenecs_ioctl( HFENECS fenecs , uint32_t ioctlfct , void *param , const size_t paramlen )
{
	RC_HANDLE rc = _SUCCESS_( RCFID_FENECS_IOCTL );

	if( ioctlfct == FNC_IOCTL_GET_LAST_ERRCODE )
	{
		if( param != NULL && paramlen == sizeof( uint64_t ) )
			*((uint64_t *)param) = get_fenecs_last_return_code();
		else
		{
			rc = _ERROR_( RCFID_FENECS_IOCTL , INVALID_DATAPTR_ERR );
			_set_last_return_code( rc );
		}
		return rc;
	}

	struct _FENECS_DRIVER_ *const driver = _driver__open( fenecs );
	if( driver == NULL )
		return _ERROR_( RCFID_FENECS_IOCTL , INVALID_HANDLE_ERR );
	else if( param == NULL )
		return _ERROR_( RCFID_FENECS_IOCTL , INVALID_DATAPTR_ERR );
	else if( paramlen == 0 )
		return _ERROR_( RCFID_FENECS_IOCTL , INVALID_LENGTH_ERR );

	switch( ioctlfct )
	{
		case FNC_IOCTL_GET_STATE:
			if( paramlen == sizeof( uint16_t ) )
				*((uint16_t *)param) = driver->_type & FNC_STATUS;
			else
				rc = _ERROR_( RCFID_FENECS_IOCTL , INVALID_DATAPTR_ERR );
			break;
		case FNC_IOCTL_GET_DRIVER_SIZE:
			if( paramlen == sizeof( uint64_t ) )
				*((uint64_t *)param) = sizeof( struct _FENECS_DRIVER_ ) - sizeof( uint64_t * );
			else
				rc = _ERROR_( RCFID_FENECS_IOCTL , INVALID_DATAPTR_ERR );
			break;

			/**
			 *  Set temporal constraint on the encryption of the message
			 */
		case FNC_IOCTL_GET_ROUNDING:
			if( paramlen == sizeof( uint32_t ) )
				*((uint32_t *)param) = (uint32_t)driver->_engine_params._rounding;
			else
				rc = _ERROR_( RCFID_FENECS_IOCTL , INVALID_DATAPTR_ERR );
			break;
		case FNC_IOCTL_SET_ROUNDING:
			if( paramlen == sizeof( uint32_t ) )
			{
				if( (driver->_type & FNC_STATUS) == FNC_UNKNOWN )
				{
					driver->_engine_params._rounding = *(uint32_t *)param;
					driver->_crc = 0;
					driver->_crc = crc64( driver , sizeof( struct _FENECS_DRIVER_ ) - sizeof( driver->_data ) );
				}
				else
					rc = _ERROR_( RCFID_FENECS_IOCTL , UNABLE_TO_PROCEED_ERR + FENECS_TYPE );
			}
			else
				rc = _ERROR_( RCFID_FENECS_IOCTL , INVALID_DATAPTR_ERR );
			break;

		case FNC_IOCTL_SET_PERMUTATION_NOISE:
			if( paramlen == sizeof( uint8_t ) )
			{
				if( (driver->_type & FNC_STATUS) == FNC_UNKNOWN )
				{
					driver->_engine_params._permutation_noise_iteration = MAX( 5 , *(uint8_t *)param );
					driver->_crc = 0;
					driver->_crc = crc64( driver , sizeof( struct _FENECS_DRIVER_ ) - sizeof( driver->_data ) );
				}
				else
					rc = _ERROR_( RCFID_FENECS_IOCTL , UNABLE_TO_PROCEED_ERR + FENECS_TYPE );
			}
			else
				rc = _ERROR_( RCFID_FENECS_IOCTL , INVALID_DATAPTR_ERR );
			break;


		case FNC_IOCTL_SET_FEISTEL_NOISE:
			if( paramlen == sizeof( uint8_t ) )
			{
				if( (driver->_type & FNC_STATUS) == FNC_UNKNOWN )
				{
					driver->_engine_params._feistel_noise_iteration = MAX( 5 , *(uint8_t *)param );
					driver->_crc = 0;
					driver->_crc = crc64( driver , sizeof( struct _FENECS_DRIVER_ ) - sizeof( driver->_data ) );
				}
				else
					rc = _ERROR_( RCFID_FENECS_IOCTL , UNABLE_TO_PROCEED_ERR + FENECS_TYPE );
			}
			else
				rc = _ERROR_( RCFID_FENECS_IOCTL , INVALID_DATAPTR_ERR );
			break;

		case FNC_IOCTL_GET_FLAGS:
			if( paramlen == sizeof( uint8_t ) )
				*((uint8_t *)param) = driver->_engine_params._flags;
			else
				rc = _ERROR_( RCFID_FENECS_IOCTL , INVALID_DATAPTR_ERR );
			break;
		case FNC_IOCTL_SET_FLAGS:
			if( paramlen == sizeof( uint8_t ) )
			{
				if( (driver->_type & FNC_STATUS) == FNC_UNKNOWN )
				{
					driver->_engine_params._flags = *(uint8_t *)param;
					driver->_crc = 0;
					driver->_crc = crc64( driver , sizeof( struct _FENECS_DRIVER_ ) - sizeof( driver->_data ) );
				}
				else
					rc = _ERROR_( RCFID_FENECS_IOCTL , UNABLE_TO_PROCEED_ERR + FENECS_TYPE );
			}
			else
				rc = _ERROR_( RCFID_FENECS_IOCTL , INVALID_DATAPTR_ERR );
			break;

			/**
			 *  the following ioctl requires a valid driver
			 */
		default:
			if( (driver->_type & FNC_INVALID) == FNC_INVALID )
			{
				_set_last_return_code( _ERROR_( RCFID_FENECS_IOCTL , INVALID_DATA_FORMAT + FENECS_TYPE ) );
				return _ERROR_( RCFID_FENECS_IOCTL , INVALID_DATA_FORMAT + FENECS_TYPE );
			}
			switch( ioctlfct )
			{
				case FNC_IOCTL_GET_MSGLEN:
					if( paramlen == sizeof( uint64_t ) )
						*((uint64_t *)param) = driver->_msg_len;
					else
						rc = _ERROR_( RCFID_FENECS_IOCTL , INVALID_DATAPTR_ERR );
					break;
					/**
					 *  Number of Feistel blocks (_feistel_block_byte units) composing the padded message
					 */
				case FNC_IOCTL_GET_DATALEN:
					if( paramlen == sizeof( uint64_t ) )
						*((uint64_t *)param) = driver->_data_len;
					else
						rc = _ERROR_( RCFID_FENECS_IOCTL , INVALID_DATAPTR_ERR );
					break;
					/**
					 *  size in bytes of one Feistel element
					 */
				case FNC_IOCTL_GET_FEISTEL_BLK_SIZE:
					if( paramlen == sizeof( uint16_t ) )
						*((uint16_t *)param) = driver->_engine_params._feistel_block_byte;
					else
						rc = _ERROR_( RCFID_FENECS_IOCTL , INVALID_DATAPTR_ERR );
					break;
					/**
					 *  Pointer to the ciphered message
					 */
				case FNC_IOCTL_GET_DATAPTR:
					if( paramlen == sizeof( void * ) )
						*((void **)param) = driver->_data;
					else
						rc = _ERROR_( RCFID_FENECS_IOCTL , INVALID_DATAPTR_ERR );
					break;
					/*
					 *	Hash of the padded message - function of the password and the message.
					 *  Published in the header as the authenticator; used in the key derivation, so altering it prevents deciphering.
					 *  A plaintext guess is testable only via a password search.
					 */
				case FNC_IOCTL_GET_MAC:
					if( paramlen == sizeof( uint64_t ) * 8 )
						memcpy( param , driver->_msg_hash , sizeof( driver->_msg_hash ) );
					else
						rc = _ERROR_( RCFID_FENECS_IOCTL , INVALID_DATAPTR_ERR );
					break;
					/**
					 *  Engine parameters of the encrypted object: diffusion rate, permutation rate and Feistel block geometry
					 */
				case FNC_IOCTL_GET_RD_PARAMS:
					if( paramlen == sizeof( struct fenecs_rd_params ) )
					{
						struct fenecs_rd_params *const p = (struct fenecs_rd_params *)param;
						p->diffusion_rate = driver->_engine_params._dfs_part_rate;
						p->permutation_rate = driver->_engine_params._perm_rate;
						p->feistel_block_byte = driver->_engine_params._feistel_block_byte;
						p->feistel_cap = driver->_engine_params._feistel_cap;
						p->feistel_floor = driver->_engine_params._feistel_floor;
					}
					else
						rc = _ERROR_( RCFID_FENECS_IOCTL , INVALID_DATAPTR_ERR );
					break;
				default:
					rc = _ERROR_( RCFID_FENECS_IOCTL , INVALID_ARGUMENT );
					break;
			}
			if( RC_SUCCESS( rc ) )
				rc = _driver_validate( driver );
			break;
	}

	return rc;
}
/*-------------------------------------------------------------------------------------	METHODS - write or serialize the object on a file system or in memory in order to be sent	*/
RC_HANDLE APICALL fenecs_serialize_file( HFENECS fenecs , FILE *const fd )
{
	struct _FENECS_DRIVER_ *const driver = _driver__open( fenecs );
	if( driver != NULL )
	{
		RC_HANDLE rc = _SUCCESS_( RCFID_FENECS_SERIALIZE_FILE );
		if( fd == NULL )
			rc = _ERROR_( RCFID_FENECS_SERIALIZE_FILE , INVALID_ARGUMENT + FILE_HANDLE );
		else if( (driver->_type & FNC_VALID) == FNC_VALID )
		{
			rc = _SUCCESS_( RCFID_FENECS_SERIALIZE_FILE );

			fpos_t pos = 0;
			fgetpos( fd , &pos );
			const size_t len = sizeof( struct _FENECS_DRIVER_ ) - sizeof( driver->_data );
			size_t nr = 0;
			/**
			 *  write the fenecs header - pointer tot he data = sizeof( driver->_data )
			 */
			if( (nr = fwrite( &(driver->_type) , 1 , len , fd )) != len )
			{
				fsetpos( fd , &pos );
				rc = _ERROR_( RCFID_FENECS_SERIALIZE_FILE , CLIB_FAILURE_ERR + FENECS_DRIVER );
			}
			/**
			 *  Append right away the encoded data
			 */
			else if( (nr = fwrite( driver->_data , driver->_engine_params._feistel_block_byte , driver->_data_len , fd )) != driver->_data_len )
			{
				fsetpos( fd , &pos );
				rc = _ERROR_( RCFID_FENECS_SERIALIZE_FILE , CLIB_FAILURE_ERR );
			}
		}
		else
			rc = _ERROR_( RCFID_FENECS_SERIALIZE_FILE , INVALID_DATA_FORMAT + FENECS_TYPE );

		return rc;
	}
	return _ERROR_( RCFID_FENECS_SERIALIZE_FILE , INVALID_HANDLE_ERR );
}
RC_HANDLE APICALL fenecs_serialize_buffer( HFENECS fenecs , void **const dest , size_t *const destlen )
{
	struct _FENECS_DRIVER_ *const driver = _driver__open( fenecs );
	if( driver != NULL )
	{
		RC_HANDLE rc = _SUCCESS_( RCFID_FENECS_SERIALIZE_BUFFER );
		if( dest == NULL )
			rc = _ERROR_( RCFID_FENECS_SERIALIZE_BUFFER , INVALID_BUFFERPTR_ERR );
		else if( destlen == NULL )
			rc = _ERROR_( RCFID_FENECS_SERIALIZE_BUFFER , INVALID_DATAPTR_ERR );
		else if( (driver->_type & FNC_CRYPTED) != FNC_CRYPTED )
			rc = _ERROR_( RCFID_FENECS_SERIALIZE_BUFFER , NOTHING_TO_DO );
		else
		{
			rc = _SUCCESS_( RCFID_FENECS_SERIALIZE_BUFFER );

			const size_t hdr_size = sizeof( struct _FENECS_DRIVER_ ) - sizeof( driver->_data );
			const size_t payload_size = (size_t)driver->_engine_params._feistel_block_byte * (size_t)driver->_data_len;
			*destlen = hdr_size + payload_size;
			uint8_t *const ptr = (uint8_t *)calloc( *destlen , sizeof( uint8_t ) );
			if( ptr != NULL )
			{
				memcpy( ptr , driver , hdr_size );
				memcpy( ptr + hdr_size , driver->_data , payload_size );
				*dest = ptr;
			}
			else
				rc = _ERROR_( RCFID_FENECS_SERIALIZE_BUFFER , OS_MEMORY_ERR );
		}
		if( RC_FAILURE( rc ) )
		{
			if( destlen != NULL )
				*destlen = 0;
			if( dest != NULL )
				*dest = NULL;
		}
		return rc;
	}
	return _ERROR_( RCFID_FENECS_SERIALIZE_BUFFER , INVALID_HANDLE_ERR );
}
/*-------------------------------------------------------------------------------------	MODIFIER - encode	*/
/**
 *  The fenecs driver is reading an input text - the message will be automatically encrypted
 */
RC_HANDLE APICALL fenecs_read( HFENECS fenecs , const uint64_t pwd[8] , const void *const src , const size_t srcdestlen )
{
	struct _FENECS_DRIVER_ *const driver = _driver__open( fenecs );
	if( driver != NULL )
	{
		RC_HANDLE rc = _SUCCESS_( RCFID_FENECS_READ );

		if( src == NULL )
			rc = _ERROR_( RCFID_FENECS_READ , INVALID_BUFFERPTR_ERR );
		else if( pwd == NULL )
			rc = _ERROR_( RCFID_FENECS_READ , INVALID_ARGUMENT );
		else if( srcdestlen == 0 || srcdestlen >= SIZE_MAX - (2 * FENECS_MIN_BLOCK) )
			rc = _ERROR_( RCFID_FENECS_READ , INVALID_LENGTH_ERR );
		else if( (driver->_type & FNC_CRYPTED) == FNC_CRYPTED )
			rc = _ERROR_( RCFID_FENECS_READ , NOTHING_TO_DO );
		else
		{
			rc = _SUCCESS_( RCFID_FENECS_READ );

			const size_t destlen = _adjust_destlen( srcdestlen );

			_set_fbb_from_size( driver , destlen );

			const size_t LR_block_byte_size = (size_t)driver->_engine_params._feistel_block_byte * 2;
			driver->_data_len = (LR_block_byte_size * ((destlen + LR_block_byte_size - 1) / LR_block_byte_size)) / driver->_engine_params._feistel_block_byte;

			driver->_data = (uint64_t *)calloc( driver->_data_len , driver->_engine_params._feistel_block_byte );

			if( driver->_data != NULL )
			{
				driver->_msg_len = srcdestlen;
				secure_zero_memory( (const char *)driver->_data , driver->_data_len * driver->_engine_params._feistel_block_byte );
				memcpy( driver->_data , src , srcdestlen );
				if( _padding_process( driver , pwd ) )
				{
					/**
					 *  Sealing order is load-bearing: memcpy -> pad -> hash(whole buffer) -> CRC -> derive.
					 *  The published hash is SHA-512 over the ENTIRE padded buffer: a function of the password and the message, NOT of the message alone.
					 *  Consequence: confirming a plaintext guess without the password costs a full password search per guess.
					 *  The CRC below must be computed AFTER the hash, so the derivation binds exactly the hash published in the header.
					 *  Reordering any of these steps changes the security properties, not just the bytes.
					 */
					hash_process512( driver->_msg_hash , (const char *)driver->_data , driver->_data_len * driver->_engine_params._feistel_block_byte );

					/**
					 *  preventing any tampering on the header through the key derivation
					 */
					const uint64_t crc = crc64( &(driver->_engine_params) , (size_t)(&driver->_data) - (size_t) & (driver->_engine_params) );

					if( _fenecs_process( driver , pwd , crc ) )
						driver->_type = (driver->_type & ~FNC_STATUS) | FNC_VALID | FNC_CRYPTED;
					else
						rc = _ERROR_( RCFID_FENECS_READ , FCT_FAILED );
				}
				else
					rc = _ERROR_( RCFID_FENECS_READ , FCT_FAILED + FENECS_PADDING );
			}
			else
				rc = _ERROR_( RCFID_FENECS_READ , OS_MEMORY_ERR );

			/**
			 *  In case of failure, simply erase any presence from the memory and set the type to INVALID
			 */
			if( RC_FAILURE( rc ) )
			{
				driver->_type = (driver->_type & ~FNC_STATUS) | FNC_INVALID;
				if( driver->_data != NULL )
				{
					secure_zero_memory( driver->_data , driver->_data_len * driver->_engine_params._feistel_block_byte );
					free( driver->_data );
					driver->_data = NULL;
				}
				driver->_msg_len = 0;
				secure_zero_memory( driver->_msg_hash , sizeof( driver->_msg_hash ) );
			}
			driver->_crc = 0;
			driver->_crc = crc64( driver , sizeof( struct _FENECS_DRIVER_ ) - sizeof( driver->_data ) );
		}
		return rc;
	}
	return _ERROR_( RCFID_FENECS_READ , INVALID_HANDLE_ERR );
}
/*-------------------------------------------------------------------------------------	ACCESSOR - decode or serialize	*/
/**
 *  decode the fenecs encrypted buffer - fenecs driver is writing the original text
 */
RC_HANDLE APICALL fenecs_write( HFENECS fenecs , const uint64_t pwd[8] , void **const dest , size_t *const len )
{
	struct _FENECS_DRIVER_ *const driver = _driver__open( fenecs );
	if( driver != NULL )
	{
		RC_HANDLE rc = _SUCCESS_( RCFID_FENECS_WRITE );
		if( dest == NULL )
			rc = _ERROR_( RCFID_FENECS_WRITE , INVALID_BUFFERPTR_ERR );
		else if( pwd == NULL )
			rc = _ERROR_( RCFID_FENECS_WRITE , INVALID_ARGUMENT );
		else if( driver->_msg_len == 0 )
			rc = _ERROR_( RCFID_FENECS_WRITE , INVALID_LENGTH_ERR );
		else if( driver->_data == NULL )
			rc = _ERROR_( RCFID_FENECS_WRITE , INVALID_DATAPTR_ERR );
		else if( (driver->_type & FNC_CRYPTED) != FNC_CRYPTED )
			rc = _ERROR_( RCFID_FENECS_WRITE , NOTHING_TO_DO );

		else
		{
			rc = _SUCCESS_( RCFID_FENECS_WRITE );

			const uint64_t crc = crc64( &(driver->_engine_params) , (size_t)(&driver->_data) - (size_t) & (driver->_engine_params) );
			if( _fenecs_process( driver , pwd , crc ) )
			{
				uint64_t h[8] = { 0 };
				hash_process512( h , (const char *)driver->_data , driver->_data_len * driver->_engine_params._feistel_block_byte );
				if( _constant_time_memcmp( driver->_msg_hash , h , sizeof( h ) ) == 0 )
				{
					*dest = driver->_data;
					*len = driver->_msg_len;
					driver->_type = (driver->_type & ~FNC_STATUS) | FNC_UNKNOWN;
				}
				else
					rc = _ERROR_( RCFID_FENECS_WRITE , INVALID_OBJECT | FENECS_MSGHASH );
			}
			else
				rc = _ERROR_( RCFID_FENECS_WRITE , FCT_FAILED );
			if( RC_FAILURE( rc ) )
			{
				driver->_type = (driver->_type & ~FNC_STATUS) | FNC_INVALID;
				secure_zero_memory( driver->_data , driver->_data_len * driver->_engine_params._feistel_block_byte );
				free( driver->_data );
			}
			/**
			 *  Erase all trace of information from the memory - the object is UNKNOWN as the data are now deciphered
			 */
			secure_zero_memory( driver->_msg_hash , sizeof( driver->_msg_hash ) );
			driver->_msg_len = 0;
			driver->_data_len = 0;
			driver->_data = NULL;

			/**
			 *  preventing any tampering on the header through the key derivation
			 */
			driver->_crc = 0;
			driver->_crc = crc64( driver , sizeof( struct _FENECS_DRIVER_ ) - sizeof( driver->_data ) );
		}
		if( RC_FAILURE( rc ) )
		{
			if( len != NULL )
				*len = 0;
			if( dest != NULL )
				*dest = NULL;
		}

		return rc;
	}
	return _ERROR_( RCFID_FENECS_WRITE , INVALID_HANDLE_ERR );
}
