/**
 *  PROJECT Shangri-La Network
 *    @file fenecs.c
 *   @brief FENECS interface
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
#include "benchmark.h"

bool fenecs_encrypt( const size_t ftype , const uint64_t pwd[8] , const uint8_t *const pt , const size_t pt_len , uint8_t *const out_buf , size_t *const out_cap )
{
	HFENECS h = fenecs_create( (uint32_t)ftype );

	int32_t rounding = 0;
	fenecs_ioctl( h , FNC_IOCTL_SET_ROUNDING , &rounding , sizeof( rounding ) );

	RC_HANDLE rc = fenecs_read( h , pwd , pt , pt_len );
	if( RC_SUCCESS( rc ) )
	{
		void *data_ptr = NULL;
		fenecs_ioctl( h , FNC_IOCTL_GET_DATAPTR , &data_ptr , sizeof( data_ptr ) );

		uint64_t data_len = 0;
		fenecs_ioctl( h , FNC_IOCTL_GET_DATALEN , &data_len , sizeof( data_len ) );

		uint16_t feistel_blk = 0;
		fenecs_ioctl( h , FNC_IOCTL_GET_FEISTEL_BLK_SIZE , &feistel_blk , sizeof( feistel_blk ) );

		const size_t ct_bytes = (size_t)data_len * (size_t)feistel_blk;
		const size_t copy_len = (ct_bytes < *out_cap) ? ct_bytes : *out_cap;
		memcpy( out_buf , data_ptr , copy_len );
		*out_cap = copy_len;
	}
	else
		*out_cap = 0;

	fenecs_close( &h );
	return *out_cap != 0;
}
size_t fenecs_encrypt_serialize( const size_t ftype , const uint64_t pwd[8] , const uint8_t *const pt , const size_t pt_len , uint8_t *const out_buf , size_t *const out_cap )
{
	size_t hdr_len = 0;

	HFENECS h = fenecs_create( (uint32_t)ftype );

	int32_t rounding = 0;
	fenecs_ioctl( h , FNC_IOCTL_SET_ROUNDING , &rounding , sizeof( rounding ) );

	RC_HANDLE rc = fenecs_read( h , pwd , pt , pt_len );
	if( RC_SUCCESS( rc ) )
	{
		uint8_t *ptr = NULL;
		size_t len = 0;
		if( RC_SUCCESS( fenecs_serialize_buffer( h , &ptr , &len ) ) )
		{
			if( *out_cap >= len )
			{
				memcpy( out_buf , ptr , len );
				fenecs_ioctl( h , FNC_IOCTL_GET_DRIVER_SIZE , &hdr_len , sizeof( hdr_len ) );
				*out_cap = len;
			}
			else
				*out_cap = 0;
			free( ptr );
		}
		else
			*out_cap = 0;
	}
	else
		*out_cap = 0;
	fenecs_close( &h );
	return hdr_len;
}
bool fenecs_deserialize_decrypt( const uint8_t *const pt , const uint64_t pwd[8] , uint8_t *const out_buf , size_t *const out_cap )
{
	bool ans = false;

	HFENECS h = fenecs_open( pt );
	if( h != NULL )
	{
		uint8_t *ptr = NULL;
		size_t len = 0;
		RC_HANDLE rc = fenecs_write( h , pwd , &ptr , &len );
		if( RC_SUCCESS( rc ) )
		{
			if( len <= *out_cap )
			{
				memcpy( out_buf , ptr , len );
				*out_cap = len;
				ans = true;
			}
			else
				*out_cap = 0;
			free( ptr );
		}
		else
			*out_cap = 0;

		fenecs_close( &h );
	}

	return ans;
}
