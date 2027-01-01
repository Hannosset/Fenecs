#include "crypt.h"

/**
 * @brief Encrypt a buffer and serialize it in a memory buffer
 * @param plain text to encrypt
 * @param plain_len length in bytes of the text to encrypt
 * @param pwd 512 bits password
 * @param out address of a pointer to receive the memory alloaation of the serialzied data - must be freed by the caller
 * @param out out_len length in byte
 * @return boolean true for success
 */
bool encrypt_buffer( const void *const plain , const size_t plain_len , const uint64_t pwd[8] , void **const out , size_t *const out_len )
{
    bool ans = false;

    HFENECS h = fenecs_create( FENECS );          // maximum-security profile
    if( h != NULL )
    {
        RC_HANDLE rc = fenecs_read( h , pwd , plain , plain_len );   // encrypts into the driver
        if( RC_SUCCESS( rc ) )
            rc = fenecs_serialize_buffer( h , out , out_len );

        ans = RC_SUCCESS( rc );
    }
    fenecs_close( &h );
    
    return ans;
}
