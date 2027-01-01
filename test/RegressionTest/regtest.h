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
#ifndef __REGTEST_H_INCLUDED__
#define __REGTEST_H_INCLUDED__

#include "crypt.h"
#include "platform_abstraction.h"

/*-------------------------------------------------------------------------------------	MACRO DEFINITION	*/
/* Test Configuration */
#define MAX_TEST_NAME_LEN       256
#define MAX_ERROR_MSG_LEN       BUFSIZ
#define MAX_TESTS               1000

/* Test Pattern Types */
#define PATTERN_ZEROS       0
#define PATTERN_ONES        1
#define PATTERN_SEQUENCE    2
#define PATTERN_RANDOM      3
#define PATTERN_ALTERNATE   4
#define PATTERN_TEXT        5

#define G_SEED_DEFAULT	"FenecsTestDefaultSeed2024"
#define G_SEED_ALT		"AltPasswordSeed_5678"
#define G_SEED_ZERO		"0000000000000000"

extern const char *g_seed;	/* defined in main.c */

/*
	All assertion macros abort the test (return result) on failure.
	TEST_ASSERT / TEST_ASSERT_EQ / TEST_ASSERT_NOT_NULL are wrapped in
	do { } while (0) so they bind correctly inside unbraced if/else,
	exactly like TEST_ASSERT2 below.
*/
#define TEST_ASSERT(condition, msg) \
    do { \
        if (!(condition)) { \
            result.result = TEST_RESULT_FAIL; \
            snprintf(result.error_msg, MAX_ERROR_MSG_LEN, "Assertion failed: %s at line %d", msg, __LINE__); \
            result.line_number = __LINE__; \
            result.file_name = __FILE__; \
            return result; \
        } \
    } while (0)

#define TEST_ASSERT2(condition, msg, ...) \
    do { \
        if (!(condition)) { \
            result.result = TEST_RESULT_FAIL; \
            snprintf(result.error_msg, MAX_ERROR_MSG_LEN, \
                     "Assertion failed (%s) at line %d: " msg, \
                     #condition, __LINE__, ##__VA_ARGS__); \
            result.line_number = __LINE__; \
            result.file_name = __FILE__; \
            return result; \
        } \
    } while (0)

#define TEST_ASSERT_EQ(expected, actual, msg) \
    do { \
        if ((expected) != (actual)) { \
            result.result = TEST_RESULT_FAIL; \
            snprintf(result.error_msg, MAX_ERROR_MSG_LEN, \
                    "%s: expected %lld, got %lld at line %d", msg, (long long)(expected), (long long)(actual), __LINE__); \
            result.line_number = __LINE__; \
            result.file_name = __FILE__; \
            return result; \
        } \
    } while (0)

#define TEST_ASSERT_NULL(ptr, msg) \
    TEST_ASSERT((ptr) == NULL, msg)

#define TEST_ASSERT_NOT_NULL(ptr, msg) \
    do { \
        if ((ptr) == NULL) { \
            result.result = TEST_RESULT_ERROR; \
            snprintf(result.error_msg, MAX_ERROR_MSG_LEN, "%s: NULL pointer at line %d", msg, __LINE__); \
            result.line_number = __LINE__; \
            result.file_name = __FILE__; \
            return result; \
        } \
    } while (0)

#define TEST_ASSERT_RC_SUCCESS(rc, msg) \
        if ( RC_FAILURE(rc) ) { \
            result.result = TEST_RESULT_FAIL; \
            snprintf(result.error_msg, MAX_ERROR_MSG_LEN, "%s: RC_HANDLE error %u at line %d", msg, (unsigned)(rc), __LINE__); \
            result.line_number = __LINE__; \
            result.file_name = __FILE__; \
            return result; \
        } \

#define TEST_ASSERT_RC_FAIL(rc, msg) \
        if ( RC_SUCCESS(rc) ) { \
            result.result = TEST_RESULT_FAIL; \
            snprintf(result.error_msg, MAX_ERROR_MSG_LEN, "%s: RC_HANDLE success %u at line %d", msg, (unsigned)(rc), __LINE__); \
            result.line_number = __LINE__; \
            result.file_name = __FILE__; \
            return result; \
        } \

#define TEST_ASSERT_RC_ERR(rc, expected_err,msg) \
        if ( RC_SUCCESS(rc) || rccode(rc) != (unsigned int)(expected_err) ) { \
            result.result = TEST_RESULT_FAIL; \
            snprintf(result.error_msg, MAX_ERROR_MSG_LEN, "%s: RC_HANDLE expected err=%u, got rc=0x%016llx (%u) at line %d", msg, (unsigned int)(expected_err) , (uint64_t)(rc) , rccode( rc ), __LINE__); \
            result.line_number = __LINE__; \
            result.file_name = __FILE__; \
            return result; \
        } \

/*
	TEST_ASSERT_STATE now checks the ioctl return code before reading the
	state word, and initializes actual_state to 0 so a failed call can
	never make the macro inspect garbage.
*/
#define TEST_ASSERT_STATE(handle, expected_state, msg) \
    do { \
        uint16_t actual_state = 0; \
        RC_HANDLE rc_state = fenecs_ioctl((handle), FNC_IOCTL_GET_STATE, &actual_state, sizeof(actual_state)); \
        if ( RC_FAILURE(rc_state) ) { \
            result.result = TEST_RESULT_ERROR; \
            snprintf(result.error_msg, MAX_ERROR_MSG_LEN, "%s: GET_STATE ioctl failed at line %d", msg, __LINE__); \
            result.line_number = __LINE__; \
            result.file_name = __FILE__; \
            return result; \
        } \
        if (!(actual_state & (expected_state))) { \
            result.result = TEST_RESULT_FAIL; \
            snprintf(result.error_msg, MAX_ERROR_MSG_LEN, "%s: Expected state 0x%X, got 0x%X at line %d", \
                    msg, (unsigned)(expected_state), (unsigned)actual_state, __LINE__); \
            result.line_number = __LINE__; \
            result.file_name = __FILE__; \
            return result; \
        } \
    } while (0)

#ifdef __cplusplus
extern "C" {
#endif

/*-------------------------------------------------------------------------------------	TYPES	*/
/* Test Result Codes */
typedef enum
{
	TEST_RESULT_PASS = 0 ,
	TEST_RESULT_FAIL ,
	TEST_RESULT_SKIP ,
	TEST_RESULT_ERROR
} TestResultCode;

/* Test Result Structure */
typedef struct
{
	const char *name;
	TestResultCode result;
	double duration_ms;
	char error_msg[MAX_ERROR_MSG_LEN];
	uint32_t line_number;
	const char *file_name;
} TestCaseResult;

/* Test Statistics */
typedef struct
{
	int total;
	int passed;
	int failed;
	int skipped;
	int errors;
	double total_time_ms;
} TestSuiteStats;

/* Test Function Type */
typedef TestCaseResult( *TestFunction )(void);

/* Test Registration */
typedef struct
{
	const char *name;
	TestFunction func;
	const char *description;
	bool critical;  /* If true, suite stops on failure */
} TestDefinition;

/* Test Suite */
typedef struct
{
	TestDefinition tests[MAX_TESTS];
	int count;
	const char *suite_name;
} TestSuite;

/* Framework API */
void test_suite_init( TestSuite *suite , const char *name );
void test_suite_register( TestSuite *suite , const char *name , TestFunction func , const char *desc , bool critical );
int test_suite_run( TestSuite *suite , TestSuiteStats *stats );
void test_suite_print_results( TestSuite *suite , TestSuiteStats *stats );
void test_suite_cleanup( TestSuite *suite );

//	------------------------------------------------------------------------------------------------------------------
//	Specific functions
int _roundtrip( const uint32_t type , const char *pwd_seed , const uint8_t *src , const size_t len , HFENECS *cipher_out );
HFENECS _do_encrypt( uint32_t type , const char *seed , const uint8_t *src , size_t len );
int _do_roundtrip( uint32_t type , const char *seed , const uint8_t *src , size_t len );
void generate_test_password( uint64_t pwd[8] , const char *seed );
void generate_test_data( uint8_t *buffer , size_t len , int pattern );
void generate_random_data( uint8_t *buffer , size_t len );
int compare_data( const void *a , const void *b , size_t len );
void print_hex_dump( const char *label , const uint8_t *data , size_t len );
boolean print_driver( HFENECS h );	/* boolean comes from windows.h (RPC typedef) — Windows-oriented diagnostic */


#ifdef __cplusplus
}
#endif

#endif	//	__REGTEST_H_INCLUDED__
