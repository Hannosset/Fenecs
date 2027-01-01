/*
 * Copyright 2027 Christophe Yves Marie Auguste Hannosset
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and limitations under the License.
 */
#include "regtest.h"

/*-------------------------------------------------------------------------------------	20. Light Fenecs round-trip	*/
TestCaseResult test_light_fenecs_roundtrip( void )
{
	TestCaseResult result = { 0 };
	result.result = TEST_RESULT_PASS;
	result.name = "light_fenecs_roundtrip";

	uint8_t msg[256];
	generate_test_data( msg , sizeof( msg ) , PATTERN_RANDOM );
	int rc = _roundtrip( FENECS_LIGHT , G_SEED_DEFAULT , msg , sizeof( msg ) , NULL );
	TEST_ASSERT( rc == 0 , "FENECS_LIGHT round-trip failed" );

	return result;
}
