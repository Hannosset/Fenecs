/**
 *  PROJECT Shangri-La Network
 *    @file perf_framework.h
 *   @brief framework for performance benchmarks
 *  @author Christophe Yves Marie Auguste Hannosset
 *    @date 2027/01/01
 * @version 1.0
 * ------------------------------------------------------
 * @section License
 * Copyright 2027 Christophe Yves Marie Auguste Hannosset
 * --------------------------------------------------------------------------------------------------------------------------------------
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at: http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and limitations under the License.
 * ---------------------------------------------------------------------------------------------------------------------------------------
 **/
#ifndef __PERF_FRAMEWORK_H_INCLUDED__
#define __PERF_FRAMEWORK_H_INCLUDED__

#define PERF_REPORT_FILE	"report/perf_report.md"
#define PERF_TRACE_FILE		"log/perf.trace.txt"

#define MAX_NR_CIPHER	7

#ifdef __cplusplus
extern "C" {
#endif
	//	-------------------------------------------------------------------------------------	TYPES/
	struct perf_cipher
	{
		const char *name;		//	cipher name (console + report)
		uint32_t ftype;			//	type ID (FENECS..GOST), mapped to cipher_types[] slot inside
		size_t iterations;      //	number of rand_encrypt() calls per corpus file
		uint32_t slot;
	};

	struct perf_context
	{
		const size_t num_bytes;		//	size in bytes of the current input
		const uint8_t *const text;
		const uint8_t *const enc_text;
		const size_t enc_len;
		const struct perf_cipher cipher;
		const int count_eval[MAX_NR_CIPHER];
	};
	//	-------------------------------------------------------------------------------------	EXTERN DECLARATION
	extern size_t( *corpus_perf_fill_hook )(uint8_t *dst , size_t len);
	//	-------------------------------------------------------------------------------------	PERF FRAMEWORK API
	const struct perf_context *const perf_init( const int fid , const char *const filename , const size_t flen );
	void perf_start( const struct perf_context *const context , const struct perf_cipher cipher );
	bool perf_encode( const struct perf_context *const context );
	void perf_end( const struct perf_context *const context );
	void perf_free( const struct perf_context *const context );
#ifdef __cplusplus
}
#endif

#endif	//	__PERF_FRAMEWORK_H_INCLUDED__
