#include "crypt.h"
#include "fenecs.hpp"

#include <iostream>

int main( const int argc , const char *const *const argv )
{
	uint64_t password[8] = { 1 , 2 , 3 , 4 , 5 , 6 , 7 , 8 };
	if( argc == 2 )
		derive_pwd( argv[1] , password );

	std::string str = "Hello, world!";
	std::vector<uint8_t> bytes( str.begin() , str.end() );

	try
	{
		Fenecs f( FENECS_RT );

		f.encrypt( bytes , password );

		std::vector<uint8_t> enc_str = f.serialize();

		std::vector<uint8_t> v = Fenecs::deserialize( enc_str.data() , enc_str.size() , password );

		std::cout << "\nbuffer correctly deserialized: '" << std::string( v.begin() , v.end() ) << "'" << std::endl;
	}
	catch( std::runtime_error ex )
	{
		std::cout << "*** ERROR " << ex.what() << std::endl;
	}
}