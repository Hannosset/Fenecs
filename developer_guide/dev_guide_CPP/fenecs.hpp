#include <cstdint>
#include <cstring>
#include <vector>
#include <stdexcept>

inline void derive_pwd( const std::string &passphrase , uint64_t pwd[8] )
{
	uint64_t hash[8];                           // 512 bits
	// your SHA-512 provider
	hash_process512( hash , passphrase.data() , passphrase.size() );
	std::memcpy( pwd , hash , 64 );
}

class Fenecs
{
private:
	HFENECS _h;

public:
	explicit Fenecs( uint32_t type = FENECS )
		: _h( fenecs_create( type ) )
	{
		if( _h == nullptr )
			throw std::runtime_error( "fenecs_create failed" );
	}
	~Fenecs( void )
	{
		fenecs_close( &_h );
	}
	Fenecs( const Fenecs & ) = delete;

	Fenecs &operator=( const Fenecs & ) = delete;

public:
	void encrypt( const std::vector<uint8_t> &plain , const uint64_t pwd[8] )
	{
		RC_HANDLE _rc = fenecs_read( _h , pwd , plain.data() , plain.size() );
		if( RC_FAILURE( _rc ) )
			throw std::runtime_error( "fenecs_read failed" );
	}

	// serialize to one contiguous buffer: header + encrypted payload
	std::vector<uint8_t> serialize( void )
	{
		void *out = nullptr;
		size_t out_len = 0;

		RC_HANDLE _rc = fenecs_serialize_buffer( _h , &out , &out_len );

		if( RC_FAILURE( _rc ) )
			throw std::runtime_error( "serialize failed" );

		std::vector<uint8_t> v( static_cast<uint8_t *>(out) , static_cast<uint8_t *>(out) + out_len );
		fenecs_free( const_cast<const void **>(&out) );
		return v;
	}

	static std::vector<uint8_t> deserialize( const void *container , size_t len , const uint64_t pwd[8] )
	{
		HFENECS h = fenecs_open( container );     // container must be 8-byte aligned
		if( h == nullptr )
			throw std::runtime_error( "fenecs_open failed" );

		void *plain = nullptr;
		size_t plain_len = 0;
		RC_HANDLE rc = fenecs_write( h , pwd , &plain , &plain_len );
		if( RC_FAILURE( rc ) )
		{
			fenecs_close( &h );
			throw std::runtime_error( "wrong key?" );
		}
		std::vector<uint8_t> v( static_cast<uint8_t *>(plain) , static_cast<uint8_t *>(plain) + plain_len );
		fenecs_free( const_cast<const void **>(&plain) );

		fenecs_close( &h );
		return v;
	}

};
