/**
 *  PROJECT Shangri-La Network
 *    @file nist_framework.h
 *   @brief nist evaluation framework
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
#ifndef __FRAMEWORK_H_INCLUDED__
#define __FRAMEWORK_H_INCLUDED__

//	-------------------------------------------------------------------------------------	MACRO DEFINITION
#define CORPUS_MAX_FILES	22
#define NIST_MAX_CIPHER	10
#define MAX_BUCKETS	100
#define	NIST_REPORT_FILE	"report/nist_report.md"
#define	NIST_CORPUS_REPORT_FILE	"report/nist_corpus_report.md"
#define	NIST_WORST_CASE_REPORT_FILE	"report/nist_worst-case_report.md"

#ifdef __cplusplus
extern "C" {
#endif

	//	-------------------------------------------------------------------------------------	TYPES/
	typedef enum
	{
		min_size , recommended_size , practical_size
	} eval_type;

	typedef struct NistTestParams
	{
		const char *test_name;              
		size_t min_data_size_bits;         
		size_t recommended_data_size_bits;  
		size_t practical_test_size_bits;     
		size_t iterations;                  
		double alpha_level;                 
		const char *notes;                  
		bool (*eval)(const struct NistTestParams param , const eval_type type);
		/*
		 *	p-values quantized (integer statistic) — the chi2 uniformity gate is invalid;
		 *	judge on proportion + min(p) only. Set for test 16 (LZ) and the random-excursions family (10-14).
		 */
		bool discrete_p;
		char* p_value_order_str;
	} NistTestParams;

	typedef unsigned char	BitSequence;

	struct nist_context
	{
		const bool keepon;	//	set to true to continue the evaluation
		const size_t num_bytes;		//	size in bytes
		const size_t num_tests;		//	number of test to run
		const uint8_t *const text;
		const uint8_t *const enc_text;
		const size_t enc_len;
		const uint8_t *const epsilon;
		const size_t total_bits;	//	size in bits of encoded text
		const double alpha;			//	_alpha value for success
		const int count_eval[NIST_MAX_CIPHER];
	};

	//	-------------------------------------------------------------------------------------	CORPUS: REAL-CONTENT VALIDATION ("corpus" command)
	/**
	 *	Random input validates a cipher on the wrong data: a keystream cipher is uniform on ANY input by construction,
	 *	and a real cipher's weaknesses show up first on structured, low-entropy content - news text, photos, music.
	 *
	 *	Three instruments, one command:
	 *	  1. Duplicate 16-byte blocks with a fixed key (the "ECB penguin" test).
	 *	  2. Byte histogram of the ciphertext: chi-square vs uniform + Shannon entropy.
	 *	  3. The full NIST battery on corpus plaintext.
	 *
	 *	Edit corpus_paths[] below before the run. Uncompressed or weakly compressed files (TXT, BMP, WAV) exercise the duplicate counter hardest; 
	 *		JPEG/MP3/FLAC are already compressed and may show zero duplicates everywhere - that is a property of the file format, not of the ciphers.
	 */

	 //	-------------------------------------------------------------------------------------	GLOBAL VARIABLES
	extern size_t( *corpus_fill_hook )(uint8_t *dst , size_t len);	/* corpus mode: set by corpus.c */
	extern uint32_t nr_corpus_loop;

	extern size_t( *worst_case_fill_hook )(uint8_t *dst , size_t len);
	 //	-------------------------------------------------------------------------------------	STATIC INLINE
	static inline void nist_headers( const char *name )
	{
		static bool nistheader = false;
		if( !nistheader )
		{
			printf( "\n--------------\n\n %-19.19s %s " , name , "(#  - Size)" );
			for( int i = 0 ; cipher_names[i] != NULL ; i++ )
				printf( "| %15.15s " , cipher_names[i] );
			printf( "| Result \n" );
			printf( "---------------------------------" );
			for( int i = 0 ; cipher_names[i] != NULL ; i++ )
				printf( "|-----------------" );
			printf( "|---------------\n" );
			nistheader = true;
		}
	}


	//	-------------------------------------------------------------------------------------	CORPUS - API
	bool corpus_nist_items( const size_t ms , const char *argv );
	bool corpus_main( const size_t ms );

	//	-------------------------------------------------------------------------------------	NIST FRAMEWORK API
	const struct nist_context *const nist_init( const struct NistTestParams param , const eval_type type );
	void gen_input( const struct nist_context *const context );
	bool encode( const uint32_t cipher , const struct nist_context *const context );
	bool rand_encode( const uint32_t cipher , const struct nist_context *const context );
	bool eval_result( const uint32_t cipher , const double p_value , const struct nist_context *const context );
	bool eval_arr_result( const uint32_t cipher , const double *const p_values , const size_t num_p_values , const struct nist_context *const context );
	bool nist_free( const struct nist_context *const context );

#ifdef __cplusplus
}
#endif

#endif	//	__FRAMEWORK_H_INCLUDED__