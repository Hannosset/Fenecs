#include "crypt.h"

static uint64_t password[8] = { 1 , 2 , 3 , 4 , 5 , 6 , 7 , 8 };
/**
* \brief derive the engine password from a typed passphrase (example convention)
* \param user_key end-user passphrase
* \param pwd 512 bit hash of the user_key
*/
static void derive_pwd( const char *const user_key , uint64_t pwd[8] )
{
	uint64_t hash[8];                           // 512 bits
	hash_process512( hash , user_key , strlen( user_key ) );   // your SHA-512 provider
	memcpy( pwd , hash , 64 );                        // little-endian host order
}

static bool save_file( const char *const filename , const char *const buffer )
{
	bool ans = false;

	FILE *const fd = fopen( filename , "wt" );
	if( fd != NULL )
	{
		ans = fwrite( buffer , sizeof( buffer[0] ) , strlen( buffer ) , fd ) == strlen( buffer );
		fclose( fd );
	}
	return ans;
}

bool encrypt_buffer( const void *const plain , const size_t plain_len , const uint64_t pwd[8] , void **const out , size_t *const out_len );
bool decrypt_buffer( const void *const container , const size_t container_len , const uint64_t pwd[8] , void **const plain , size_t *const plain_len );
bool encrypt_file( const char *const in_path , const char *const out_path , const uint64_t pwd[8] );
void ioctl_configure_display( const uint64_t pwd[8] , const void *const message , const size_t message_len );

int main( const int argc , const char *const *const argv )
{
	if( argc > 1 )
		derive_pwd( argv[1] , password );

	const char *const sample_text = "Hello world - this is Fenecs";
	printf( "Original message '%s' of length %zu\n" , sample_text , strlen( sample_text ) );

	//Example 1 and example 2
	uint8_t *serialized_buffer = NULL;
	size_t outlen = 0;
	printf( "\nExample 1:\n" );
	if( encrypt_buffer( sample_text , strlen( sample_text ) , password , &serialized_buffer , &outlen ) )
	{
		printf( "\tencrypt_buffer() success - buffer serialized: %zu text -> %zu encrypted\n" , strlen( sample_text ) , outlen );

		char *deciphered_sample_text = NULL;
		size_t text_len = 0;
		printf( "\nExample 2:\n" );
		if( decrypt_buffer( serialized_buffer , outlen , password , &deciphered_sample_text , &text_len ) )
		{
			printf( "\tdeciphered message '%*.*s' of length %zu\n" , (int)text_len , (int)text_len , deciphered_sample_text , text_len );
			fenecs_free( &deciphered_sample_text );
		}
		else
			fprintf( stderr , "*** ERROR deciphering serialized buffer\n" );
		fenecs_free( &serialized_buffer );
	}
	else
		fprintf( stderr , "*** ERROR encoding a sample text\n" );

	//Example 3
	printf( "\nExample 3:\n" );
	if( save_file( "hello.txt" , sample_text ) )
		if( encrypt_file( "hello.txt" , "hello.txt.enc" , password ) )
			printf( "\tfile successfully encrypted and available to decipher for one hour\n\texercise: create a small application to decipher the file: you have one hour\n" );
		else
			fprintf( stderr , "*** ERROR while encrypting the file\n" );
	else
		fprintf( stderr , "*** ERROR: unable to create the sample text file\n" );

	//Example 5
	printf( "\nExample 5:\n" );
	ioctl_configure_display( password , sample_text , strlen( sample_text ) );

	printf( "\n\n\t<press key to close>\n" );
	getchar();

	return 0;
}