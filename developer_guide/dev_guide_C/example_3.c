#include "crypt.h"

static bool read_file( const char *const in_path , void **const buf , size_t *const sz )
{
    bool ans = false;

    *buf = NULL;
    *sz = 0;

    FILE *const fdin = fopen( in_path , "rb" );
    if( fdin != NULL )
    {
        // read the whole file (containers are file-sized; see limits in the whitepaper)
        fseek( fdin , 0 , SEEK_END );
        *sz = ftell( fdin );
        fseek( fdin , 0 , SEEK_SET );

        *buf = malloc( *sz );
        if( fread( *buf , 1 , *sz , fdin ) == *sz )
            ans = true;
        fclose( fdin );
    }

    return ans;
}
/**
 * @brief Encrypt a file in a new file
 * @details: decrypting back -> fenecs_fopen(FILE*) on out_path, then fenecs_write as in Example 2
 * @param in_path file to encrypt
 * @param out_path encrypte file
 * @param pwd 512 bits password
 * @return true if the file is encypted
 */
bool encrypt_file( const char *const in_path , const char *const out_path , const uint64_t pwd[8] )
{
    bool ans = false;

    HFENECS h = fenecs_create( FENECS_LIGHT );    // profile by classification
    if( h != NULL )
    {
        char *buf = NULL;
        size_t sz = 0;
        if( read_file( in_path , &buf , &sz ) )
        {
            // temporal key activated, the file will be accessible for 60 min or 1 hr
            uint32_t rounding = 60;
            RC_HANDLE rc = fenecs_ioctl( h , FNC_IOCTL_SET_ROUNDING , &rounding , sizeof( rounding ) );
            if( RC_FAILURE( rc ) )
                fprintf( stderr , "** Error setting the temporal constraint - file will always be accessible with the right password\n" );

            rc = fenecs_read( h , pwd , buf , sz );
            if( RC_SUCCESS( rc ) )
            {
                unlink( out_path );
                FILE *const fdout = fopen( out_path , "wb" );
                if( fdout != NULL )
                {
                    rc = fenecs_serialize_file( h , fdout );
                    ans = RC_SUCCESS( rc );
                    fclose( fdout );
                }
            }
        }
        fenecs_close( &h );
    }
    return ans;
}
