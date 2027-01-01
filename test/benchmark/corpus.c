/**
 *  PROJECT Shangri-La Network
 *    @file corpus.c
 *   @brief running the NIST test set over a large, structured collection of written or spoken texts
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
#include "benchmark.h"

/*-------------------------------------------------------------------------------------	LOCAL CONSTANTS	*/
static const char *corpus_paths[] =
{
	 "./Data/4KB.txt"
	,"./Data/16KB.txt"
	,"./Data/64KB.txt"
	,"./Data/2025-03-31 21-33-19.JPG"
	,"./Data/photo_2026-02-20_21-08-47.jpg"
	,"./Data/1MB.zip"
	,"./Data/500KB.txt"
	,"./Data/photo_2023-01-16_03-57-36.jpg"
	,"./Data/1MB.txt"
	,"./Data/C_Language.pdf"
	,"./Data/My favorite Russian beverage.mp4"
	,"./Data/photo_2025-10-13_19-54-16.jpg"
	,"./Data/C_Language.docx"
	,"./Data/22902.jpg"
	,"./Data/08 Black Night.zip"
	,"./Data/08 Black Night.mp3"
	,"./Data/05.Simple Man.mp3"
	,"./Data/How to make pappardelle pasta.mp4"
	,"./Data/Badma Khanda - Solongo.mp4"
	,"./Data/Miralza - Olore.mp4"
	, NULL
};

/*-------------------------------------------------------------------------------------	MACRO DEFINITION	*/
#define CORPUS_NIST_COUNT NIST_TESTS_COUNT

/*-------------------------------------------------------------------------------------	LOCAL VARIABLES	*/
static FILE *corpus_fps[CORPUS_MAX_FILES];
static int corpus_nfiles = 0;
static size_t corpus_pos = 0;				/* cyclic loader: current file index */

/*-------------------------------------------------------------------------------------	GLOBAL VARIABLES	*/
size_t( *corpus_fill_hook )(uint8_t *dst , size_t len) = NULL;	/* corpus mode: set by corpus.h */
uint32_t nr_corpus_loop = 5;

/*-------------------------------------------------------------------------------------	LOCAL FUNCTIONS	*/
static size_t corpus_fill_impl( uint8_t *dst , size_t len )
{
	size_t done = 0;

	if( corpus_nfiles != 0 && corpus_fps[corpus_pos % (size_t)corpus_nfiles] != NULL )
	{
		while( done < len )
		{

			FILE *fp = corpus_fps[corpus_pos % (size_t)corpus_nfiles];
			size_t got = fread( dst + done , 1 , len - done , fp );
			done += got;

			if( got == 0 || feof( fp ) )						/* end of file: rewind, move to the next one */
			{
				fseek( fp , 0 , SEEK_SET );
				break;
			}
		}
		corpus_pos++;
	}
	else
		corpus_pos += 1;
	trace_fmt( " corpus-nist file '%s' (len=%lld)\n       " , corpus_paths[corpus_pos % (size_t)corpus_nfiles] , done );
	return done;
}

static int corpus_setup( void )
{
	FILE *const fdrpt = fopen( report_filename( report_corpus ) , "at" );
	int i;
	int n = 0;
	for( i = 0; i < CORPUS_MAX_FILES && corpus_paths[i] != NULL; i++ )
	{
		FILE *fd = fopen( corpus_paths[i] , "rb" );
		if( fd == NULL )
			trace_fmt( "  [corpus] cannot open %s - skipped\n" , corpus_paths[i] );
		else
		{
			long sz;
			fseek( fd , 0 , SEEK_END );
			sz = ftell( fd );
			fseek( fd , 0 , SEEK_SET );
			if( fdrpt != NULL )
				fprintf( fdrpt , "  [corpus] %s: %ld bytes\n" , corpus_paths[i] , sz );
			printf( "  [corpus] %s: %ld bytes\n" , corpus_paths[i] , sz );
			corpus_fps[n++] = fd;
		}
	}
	if( fdrpt != NULL )
		fclose( fdrpt );

	if( n == 0 )
	{
		printf( "  [corpus] no input files - edit corpus_paths[] in corpus.h\n" );
		return 0;
	}
	corpus_nfiles = n;
	corpus_fill_hook = corpus_fill_impl;	/* declared in framework.h */
	return 1;
}
static bool corpus_nist( const size_t ms )
{
	bool ans = true;

	nist_headers( "SP800-22 corpus" );
	for( int i = 0; (size_t)i < CORPUS_NIST_COUNT; i++ )
		if( nist_tests[i].eval != NULL )
		{
			struct NistTestParams nist_corpus = nist_tests[i];
			nist_corpus.iterations = 0;
			while( corpus_paths[nist_corpus.iterations] != NULL )
				nist_corpus.iterations += 1;
			nist_corpus.iterations *= nr_corpus_loop;	//	 nist_corpus.iterations *((nist_tests[i].iterations + nist_corpus.iterations - 1) / nist_corpus.iterations);
			nist_corpus.recommended_data_size_bits = ms * 8;
			const bool rc = nist_tests[i].eval( nist_corpus , recommended_size );
			if( ans )
				ans = rc;
		}

	return ans;
}
static inline uint64_t corpus_block_hash( const uint8_t *b )
{
	uint64_t h = 0xcbf29ce484222325ULL;		/* FNV-1a over 16 bytes */
	int i;

	for( i = 0; i < 16; i++ )
	{
		h ^= b[i];
		h *= 0x100000001b3ULL;
	}
	return h;
}
static inline int corpus_cmp_u64( const void *a , const void *b )
{
	uint64_t x = *(const uint64_t *)a , y = *(const uint64_t *)b;

	return (x < y) ? -1 : (x > y) ? 1 : 0;
}
static inline int nr_cipher( void )
{
	int nc = 0;
	while( cipher_names[nc] != NULL )
		nc++;
	return nc;
}
static bool corpus_duplicate_test( const size_t size )
{
	const int nc = nr_cipher();
	bool hdr_logged = false;

	FILE *const fd = fopen( report_filename( report_corpus ) , "at" );
	if( fd != NULL )
	{
		fprintf( fd , "\n#*=== Corpus duplicate-block test (16-byte blocks, fixed key) ===*\n" );
		fprintf( fd , "  **Uniform output gives chi2 = 255 +- 23 and entropy = 8.00 bits/byte.\n" );
		fprintf( fd , "  Stream ciphers: 0 duplicates by construction.\n" );
		if( size / 1024 > 1024 )
			fprintf( fd , "  Input files content capped to %llu MB.\n" , size / (1024 * 1024) );
		else
			fprintf( fd , "  Input files content capped to %llu KB.\n" , size / 1024 );
		fprintf( fd , "  AES-128-R2 fires on redundant files - the control that proves the counter works.**\n\n" );
		fprintf( fd , "  %-18s | %12s | %10s | %8s | %12s | %10s\n" , "Cipher" , "Blocks" , "Dups" , "MaxRep" , "Chi2" , "Entropy" );
		fprintf( fd , " --------------------|-------------|------------|----------|--------------|------------\n" );
	}
	printf( "\n#*=== Corpus duplicate-block test (16-byte blocks, fixed key) ===*\n" );
	printf( "  **Uniform output gives chi2 = 255 +- 23 and entropy = 8.00 bits/byte.\n" );
	printf( "  Stream ciphers: 0 duplicates by construction.\n" );
	if( size / 1024 > 1024 )
		printf( "  Input files content capped to %llu MB.\n" , size / (1024 * 1024) );
	else
		printf( "  Input files content capped to %llu KB.\n" , size / 1024 );
	printf( "  AES-128-R2 fires on redundant files - the control that proves the counter works.**\n\n" );
	printf( "  %-18s | %-30.30s | %12s | %10s | %8s | %12s | %10s\n" , "Cipher" , "filename" , "Blocks" , "Dups" , "MaxRep" , "Chi2" , "Entropy" );
	printf( "  -------------------|--------------------------------|--------------|------------|----------|--------------|------------\n" );

	uint8_t *const text = (uint8_t *)malloc( size );
	uint8_t *const enc_text = (uint8_t *)malloc( size + 256 );
	uint64_t *const blk = (uint64_t *)malloc( (size / 16 + 16) * sizeof( uint64_t ) );
	if( text == NULL || enc_text == NULL || blk == NULL )
	{
		printf( "  ERROR: out of memory\n" );
		free( text ); free( enc_text ); free( blk );
		return false;
	}

	for( int c = 0; c < nc; c++ )
	{
		size_t prev_dups = 0;         /* declare next to dups */
		size_t tot_blocks = 0 , dups = 0 , maxrep = 0 , tot_bytes = 0;
		uint64_t hist[256] = { 0 };
		size_t per_file_dups[CORPUS_MAX_FILES] = { 0 };

		double chi = 0.0 , ent = 0.0;
		char _buffer[200] = { 0 };

		for( int f = 0; f < corpus_nfiles; f++ )
		{
			char tmp[200] = { 0 };
			sprintf( tmp , " %-30.30s" , strrchr( corpus_paths[f] , '/' ) + 1 );
			sprintf( _buffer , "  %-18s | %-30.30s " , cipher_names[c] , tmp );
			printf( _buffer );
			for( int j = 0 ; j < strlen( _buffer ) ; j++ )
				putchar( '\b' );

			FILE *fp = fopen( corpus_paths[f] , "rb" );
			if( fp == NULL )
			{
				trace_fmt( "ERROR: unable to open file %s - ABORT evaluation\n" , corpus_paths[f] );
				continue;
			}

			const size_t text_len = fread( text , 1 , size , fp );
			fclose( fp );
			if( text_len < 16 )
			{
				trace_fmt( "ERROR: less than 16 bytes were accessible for file %s - ABORT evaluation\n" , corpus_paths[f] );
				continue;
			}

			size_t enc_len = text_len + 256;
			encrypt( (uint32_t)c , text , text_len , enc_text , &enc_len );

			const size_t nblk = enc_len / 16;
			for( int i = 0; i < nblk; i++ )
				blk[i] = corpus_block_hash( enc_text + i * 16 );
			qsort( blk , nblk , sizeof( uint64_t ) , corpus_cmp_u64 );

			for( int i = 0 , run = 1; i < nblk; i++ )
			{
				if( i + 1 < nblk && blk[i] == blk[i + 1] )
				{
					run++;
					dups++;
				}
				else
				{
					if( run > maxrep )
						maxrep = run;
					run = 1;
				}
			}
			per_file_dups[f] = dups - prev_dups;
			prev_dups = dups;

			tot_blocks += nblk;
			for( int i = 0; i < enc_len; i++ )
				hist[enc_text[i]]++;
			tot_bytes += enc_len;

			char tmp2[15];
			format_size( tot_blocks , tmp2 , sizeof( tmp2 ) );
			sprintf( _buffer , "  %-18s | %-30.30s | % 12s | % 10llu | % 8llu | % 12.1f | % 10.4f" , cipher_names[c] , tmp , tmp2 , (unsigned long long)dups , (unsigned long long)maxrep , chi , ent );
			printf( _buffer );
			for( int j = 0 ; j < strlen( _buffer ) ; j++ )
				putchar( '\b' );
		}
		if( tot_bytes > 0 )
		{
			for( int i = 0; i < 256; i++ )
			{
				const double e = (double)tot_bytes / 256.0;
				const double o = (double)hist[i];
				chi += (o - e) * (o - e) / e;

				const double p = o / (double)tot_bytes;
				if( p > 0.0 )
					ent -= p * log( p ) / log( 2.0 );
			}
		}
		char tmp2[15];
		format_size( tot_blocks , tmp2 , sizeof( tmp2 ) );
		printf( "  %-18s | %-30.30s | % 12s | % 10llu | % 8llu | % 12.1f | % 10.4f\n" , cipher_names[c] , "          *.* " , tmp2 , (unsigned long long)dups , (unsigned long long)maxrep , chi , ent );
		if( fd != NULL )
			fprintf( fd , "  %-18s |% 12s | % 10llu | % 8llu | % 12.1f | % 10.4f\n" , cipher_names[c] , tmp2 , (unsigned long long)dups , (unsigned long long)maxrep , chi , ent );


		if( dups > 0 )						/* where the repeats live */
		{
			if( !hdr_logged )
			{
				trace_fmt( "\n#*=== Corpus duplicate-block test (16-byte blocks, fixed key) ===*\n" );
				trace_fmt( "  **Uniform output gives chi2 = 255 +- 23 and entropy = 8.00 bits/byte.\n" );
				trace_fmt( "  Stream ciphers: 0 duplicates by construction.\n" );
				trace_fmt( "  AES-128-R2 fires on redundant files - the control that proves the counter works.**\n\n" );
				trace_fmt( "  %-18s | %10s | %10s | %8s | %12s | %10s\n" , "Cipher" , "Blocks" , "Dups" , "MaxRep" , "Chi2" , "Entropy" );
				trace_fmt( "  -------------------|------------|------------|----------|--------------|------------\n" );
				hdr_logged = true;
			}
			trace_fmt( "  %-18s | %10llu | %10llu | %8llu | %12.1f | %10.4f\n" , cipher_names[c] , (unsigned long long)tot_blocks , (unsigned long long)dups , (unsigned long long)maxrep , chi , ent );
			for( int f = 0; f < corpus_nfiles; f++ )
				if( per_file_dups[f] > 0 )
				{
					trace_fmt( "      %-16s %llu dups\n" , corpus_paths[f] , (unsigned long long)per_file_dups[f] );
				}
		}
	}

	if( fd != NULL )
		fclose( fd );
	free( text ); free( enc_text ); free( blk );

	return true;
}
/*-------------------------------------------------------------------------------------	API	*/
bool corpus_nist_items( const size_t ms , const char *argv )
{
	reset_file( NIST_CORPUS_REPORT_FILE );
	trace_open( "log/corpus.trace.txt" );
	if( !corpus_setup() )
		return false;
	nist_headers( "SP800-22 corpus" );

	const char *str = argv;
	while( str != NULL )
	{
		char *next = strchr( str , '-' );
		if( next != NULL )
			*next++ = '\0';
		const int i = atoi( str ) - 1;
		if( nist_tests[i].eval != NULL )
		{
			struct NistTestParams nist_corpus = nist_tests[i];
			nist_corpus.iterations = 0;
			while( corpus_paths[nist_corpus.iterations] != NULL )
				nist_corpus.iterations += 1;
			nist_corpus.iterations *= nr_corpus_loop;
			nist_corpus.recommended_data_size_bits = ms * 8;

			nist_tests[i].eval( nist_corpus , recommended_size );
		}
		str = next;
	}

	trace_close();

	return true;
}

bool corpus_main( const size_t ms )
{
	reset_file( NIST_CORPUS_REPORT_FILE );
	trace_open( "log/corpus.trace.txt" );
	report_header( report_corpus , ms );

	printf( "================================================================\n" );
	printf( "   FENECS real-content validation (corpus)\n" );
	printf( "================================================================\n\n" );

	if( !corpus_setup() )
		return false;

	corpus_duplicate_test( ms );
	corpus_nist( ms );					/* full battery on real content - as long as a normal nist run */

	report_trailer( report_corpus );
	corpus_fill_hook = NULL;				/* back to random input for anything that follows */
	trace_close();
	return true;
}

