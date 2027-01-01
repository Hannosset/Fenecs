/*
 *	19. Repeated alloc/free (no leaks).
 *	19b. Double close must be harmless and clear the handle.
 */
TestCaseResult test_repeated_alloc_free( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "repeated_alloc_free";

	uint64_t pwd[8] = { 0 };
	generate_test_password( pwd , G_SEED_DEFAULT );

	uint8_t msg[64];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );

	for( int i = 0 ; i < 100 ; i++ )
	{
		HFENECS h = fenecs_create( FENECS );
		TEST_ASSERT_NOT_NULL( h , "fenecs_create failed in loop" );

		RC_HANDLE rc = fenecs_read( h , pwd , msg , sizeof( msg ) );
		if( RC_FAILURE( rc ) )
		{
			fenecs_close( &h );
			TEST_ASSERT( 0 , "fenecs_read failed in loop" );
		}

		fenecs_close( &h );
	}

	return result;
}

TestCaseResult test_double_close( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "double_close";

	HFENECS h = fenecs_create( FENECS );
	TEST_ASSERT_NOT_NULL( h , "create failed" );

	fenecs_close( &h );

	/*	Second close on the same (already cleared) handle must be harmless
		and leave the handle NULL. If the library documents a different
		contract, assert that instead. */
	fenecs_close( &h );

	TEST_ASSERT( h == NULL , "handle not cleared after close" );

	return result;
}
