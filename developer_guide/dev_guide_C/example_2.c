#include "crypt.h"

/**
 * @brief Decrypt a serialized buffer
 * @param container serialized buffer
 * @param container_len length in bytes of the serialized buffer
 * @param pwd 512 bits password
 * @param plain decrypted text - caller must free the memory after usage
 * @param plain_len length of the decrypted text
 * @return true in case of success
 */
bool decrypt_buffer( const void *const container , const size_t container_len , const uint64_t pwd[8] , void **const plain , size_t *const plain_len )
{
    bool ans = false;

    HFENECS h = fenecs_open( container );         // src must be 8-byte aligned
    if( h != NULL )
    {
        RC_HANDLE rc = fenecs_write( h , pwd , plain , plain_len );
        if( RC_SUCCESS( rc ) )
            ans = true;
        fenecs_close( &h );
    }
    return ans;
}
