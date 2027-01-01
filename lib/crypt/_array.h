/**
 *  PROJECT Shangri-La Network
 *    @file _array.h
 *   @brief simple interface to manage arrays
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
#ifndef __LOCAL_ARRAY_H_INCLUDED__
#define	__LOCAL_ARRAY_H_INCLUDED__

#ifdef __cplusplus
extern "C" {
#endif

	/*-------------------------------------------------------------------------------------		TYPES	*/
	typedef struct _handle_array
	{
		uint32_t nr_items;
		const uint32_t _elem_size;
		const uint32_t _dimension;
		uint32_t _;
		ALIGN( 64 ) uint8_t ptr[];  /* Ensure alignment */
	} *const _HANDLE_ARRAY;

	/*-------------------------------------------------------------------------------------		LOCAL VARIABLES	*/
	static const struct _handle_array no_mem_array = { 0 };

	/*-------------------------------------------------------------------------------------		LOCAL METHODS	*/
	/**
	 *  _array_create never returns NULL for a disabled layer - it returns the immutable empty sentinel, for which _valid_array() is false.
	 *  NULL is still returned on genuine allocation failure: dereferencing it crashes, and that is by design (see allocation policy).
	 *  Contract: _valid_array() must never be called on a possibly-NULL handle - only on handles known to be either a real array or the sentinel.
	 */
	static inline _HANDLE_ARRAY _array_create( const uint32_t element_size , const uint32_t dimension )
	{
		if( element_size > 0 && dimension > 0 )
		{
			struct _handle_array*arr = (struct _handle_array*)calloc( 1 , sizeof( struct _handle_array ) + element_size * dimension );
			if( arr != NULL )
			{
				memcpy( (void *)&(arr->_elem_size) , &element_size , sizeof( arr->_elem_size ) );
				memcpy( (void *)&(arr->_dimension) , &dimension , sizeof( arr->_dimension ) );
			}
			return (_HANDLE_ARRAY)arr;
		}
		return (_HANDLE_ARRAY)&no_mem_array;
	}
	/**
	 *	\brief WHAT: clear the content of the array of any previously assigned information
	 *  WHY: prevent leaking information and allow reusage of athe allocated space
	 */
	static inline void _array_clear( _HANDLE_ARRAY harray )
	{
		if( harray != NULL )
		{
			harray->nr_items = 0;
			if( harray->_elem_size > 0  )
				secure_zero_memory( harray->ptr , (harray->_dimension) * (harray->_elem_size) );
		}
	}
	/**
	 *	\brief WHAT: free fthe memory allocated for the array structure - zero the memory
	 *  WHY: free memory to allow new space reallocation
	 */
	static inline void _array_destroy( _HANDLE_ARRAY*harray )
	{
		if( harray != NULL && *harray != NULL )
		{
			if( (*harray)->_elem_size > 0  )
			{
				secure_zero_memory( (*harray) , sizeof( struct _handle_array ) + (*harray)->_elem_size * (*harray)->_dimension );
				free( *harray );
				*(void **)harray = NULL;
			}
		}
	}
	/*-------------------------------------------------------------------------------------		LOCAL PREDICATE	*/
	/**
	 *	\brief WHAT: check if the array is a valid container of informaiton
	 *  WHY: this is used to know if the memory allocating the structure and the data is correctly allocated.
	 */
	static inline bool _valid_array( _HANDLE_ARRAY harray )
	{
		return harray != NULL && harray->_elem_size != 0;
	}

#ifdef __cplusplus
}
#endif

#endif	//	__LOCAL_ARRAY_H_INCLUDED__
