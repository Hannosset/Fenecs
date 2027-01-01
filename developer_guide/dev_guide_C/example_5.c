#include "crypt.h"

void ioctl_configure_display( const uint64_t pwd[8] , const void *const message , const size_t message_len )
{
	HFENECS h = fenecs_create( FENECS_LIGHT );
	if( h != NULL )
	{
		// --- configure before the first encryption -------------------------------

		// Activate the side-channel for the FENECS_LIGHT
		uint8_t  flags = 0;
		RC_HANDLE rc = fenecs_ioctl( h , FNC_IOCTL_GET_FLAGS , &flags , sizeof( flags ) );
		if( RC_SUCCESS( rc ) )
		{
			// Activate the side-channel for the fenecs light (default is off)
			flags |= FENECS_FLAG_SIDE_CHANNEL;
			rc = fenecs_ioctl( h , FNC_IOCTL_SET_FLAGS , &flags , sizeof( flags ) );
			if( RC_FAILURE( rc ) )
				fprintf( stderr , "\n***  ERROR: unable to update the FENECS flags\n" );
		}
		// Allow acces to the file for the next 5 days.
		uint32_t rounding = 5 * 24 * 60 * 60;
		fenecs_ioctl( h , FNC_IOCTL_SET_ROUNDING , &rounding , sizeof( rounding ) );

		// Set the noise 
		uint8_t perm_noise = 5;    // side-channel iterations (min 5)
		fenecs_ioctl( h , FNC_IOCTL_SET_PERMUTATION_NOISE , &perm_noise , sizeof( perm_noise ) );

		// --- encrypt, then display the engine information -------------------------
		fenecs_read( h , pwd , message , message_len );

		uint16_t state = 0;      
		fenecs_ioctl( h , FNC_IOCTL_GET_STATE , &state , sizeof( state ) );
		uint64_t msglen = 0;     
		fenecs_ioctl( h , FNC_IOCTL_GET_MSGLEN , &msglen , sizeof( msglen ) );
		uint64_t datalen = 0;    
		fenecs_ioctl( h , FNC_IOCTL_GET_DATALEN , &datalen , sizeof( datalen ) );
		uint16_t blk = 0;        
		fenecs_ioctl( h , FNC_IOCTL_GET_FEISTEL_BLK_SIZE , &blk , sizeof( blk ) );
		uint64_t dsize = 0;      
		fenecs_ioctl( h , FNC_IOCTL_GET_DRIVER_SIZE , &dsize , sizeof( dsize ) );
		printf( "\nFENECS PARAMETERS\n" 
			    "         state = 0x%04x\n"  
			    "       msg len = %llu B\n"  
			    "padded msg len = %llu B\n"  
			    "           fbb = %u B\n" 
			    " driver length = %llu B\n" ,
			state , (unsigned long long)msglen , 
			(unsigned long long)datalen ,
			(unsigned)blk , (unsigned long long)dsize 
		);
		
		struct fenecs_rd_params rp = { 0 };
		fenecs_ioctl( h , FNC_IOCTL_GET_RD_PARAMS , &rp , sizeof( rp ) );
		printf( "\nDRIVER PARAMETERS\n"
			"     diffusion = %u %%\n"  
			"   permutation = %u %%\n" 
			"feistel rounds = ]%u..%u]\n"
			"         block = %u B\n" ,
			rp.diffusion_rate , rp.permutation_rate , 
			rp.feistel_floor , rp.feistel_cap ,
			rp.feistel_block_byte 
		);

		uint64_t mac[8] = { 0 };
		fenecs_ioctl( h , FNC_IOCTL_GET_MAC , mac , sizeof( mac ) );
		printf( "\nmessage hash: " I64_XFMT " " I64_XFMT "...\n" , mac[0] , mac[1] );

		fenecs_close( &h );
	}
}