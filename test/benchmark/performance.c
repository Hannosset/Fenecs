/**
 *  PROJECT Shangri-La Network
 *    @file performance.c
 *   @brief Performance evluation main entry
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

//	-------------------------------------------------------------------------------------------------------- LOCAL VARIABLES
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
//	-------------------------------------------------------------------------------------------------------- MACRO DEFINITION

//	-------------------------------------------------------------------------------------------------------- LOCAL VARIABLES
static struct perf_cipher ciphers[MAX_NR_CIPHER] =
{
	  { "Fenecs" , FENECS , 30 , 0}
	, { "Fenecs Light" , FENECS_LIGHT , 30 , 1 }
	, { "Fenecs RT" , FENECS_RT , 30 , 2 }
	, { "ChaCha20" , CHACHA20 , 15 , 3 }
	, { "AES-256-CTR" , AES_256_CTR , 15 , 4 }
	, { "AES-128-R2" , AES_128_R2 , 15 , 5 }
	, { "3-DES" , TRIPLE_DES , 15 , 6 }
//	, { "GOST-34.12-2015" , GOST , 1 , 7 }
};

static FILE *corpus_fps[CORPUS_MAX_FILES];
static size_t corpus_flen[CORPUS_MAX_FILES];
static int corpus_nfiles = 0;
static size_t corpus_pos = 0;				/* cyclic loader: current file index */
static int corpus_perf_fid = -1;	/* perf mode: the file being measured, or -1 for cyclic */

/*-------------------------------------------------------------------------------------	GLOBAL VARIABLES	*/
size_t( *corpus_perf_fill_hook )(uint8_t *dst , size_t len) = NULL;	/* corpus mode: set by corpus.h */

//	-------------------------------------------------------------------------------------------------------- STATIC INLINES
static inline void performance_headers( void )
{
	printf( "\n %-30.30s " , "File                  rate fct" );
	for( int i = 0 ; i < sizeof( ciphers ) / sizeof( ciphers[0] ) ; i++ )
		printf( " | %15.15s" , ciphers[i].name );
	printf( "\n %-30s" , "-------------------------------" );
	for( int i = 0 ; i < sizeof( ciphers ) / sizeof( ciphers[0] ) ; i++ )
		printf( "-|-%15.15s" , "---------------" );
}
static size_t corpus_fill_impl( uint8_t *dst , size_t len )
{
	if( corpus_perf_fid >= 0 && corpus_perf_fid < (int)(sizeof( corpus_paths ) / sizeof( corpus_paths[0] )) - 1 && corpus_fps[corpus_perf_fid] != NULL )
	{
		FILE *const fp = corpus_fps[corpus_perf_fid];
		fseek( fp , 0 , SEEK_SET );
		const size_t done = fread( dst , 1 , len , fp );
		char tmp[20] = { 0 };
		format_size( (unsigned long long)corpus_flen[corpus_perf_fid] , tmp , sizeof( tmp ) );
		trace_fmt( " [perf] loaded '%s' : %llu of %s\n" , corpus_paths[corpus_perf_fid] , (unsigned long long)done , tmp );
		return done;
	}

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
	char tmp[20] = { 0 };
	format_size(done , tmp , sizeof( tmp ) );
	trace_fmt( "\n corpus-nist file '%s' (len=%s)" , corpus_paths[corpus_pos % (size_t)corpus_nfiles] , tmp );
	return done;
}
static inline size_t corpus_setup( void )
{
	size_t maxlen = 0;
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
			corpus_flen[i] = sz;
			maxlen = MAX( maxlen , sz );
			fseek( fd , 0 , SEEK_SET );
			char tmp[20] = { 0 };
			format_size( sz , tmp , sizeof( tmp ) );
			if( fdrpt != NULL )
				fprintf( fdrpt , "  [corpus] %s: %s\n" , corpus_paths[i] , tmp );
			printf( "  [corpus] %s: %s\n" , corpus_paths[i] , tmp );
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
	corpus_perf_fill_hook = corpus_fill_impl;	/* declared in framework.h */
	return maxlen;
}
//	-------------------------------------------------------------------------------------------------------- A.P.I.
bool performance_benchmark( void )
{
	printf( "================================================================\n" );
	printf( "   FENECS Performance Benchmark Suite\n" );
	printf( "   Corpus files, each in its totality, %s\n" , "rand_encrypt() per call" );
	printf( "================================================================\n\n" );

	const size_t maxlen = corpus_setup();

	trace_open( PERF_TRACE_FILE );
	performance_headers();
	
	report_header( report_performance , 0 );

	for( int fid = 0; fid < CORPUS_MAX_FILES && corpus_paths[fid] != NULL; fid++ )
	{
		corpus_perf_fid = fid;		/* hook serves this file; [perf] loaded line prints it */
		const struct perf_context *context = perf_init( fid , corpus_paths[fid] , corpus_flen[fid] );

		for( int i = 0 ; i < MAX_NR_CIPHER ; i++ )
		{
			perf_start( context , ciphers[i] );

			while( perf_encode( context ) )
				;
			
			perf_end( context );
		}
		perf_free( context );
	}
	trace_fmt( "=== PERF corpus battery complete ===\n" );
	trace_close();

	return true;
}
