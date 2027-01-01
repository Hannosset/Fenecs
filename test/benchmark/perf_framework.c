/**
 *  PROJECT Shangri-La Network
 *    @file perf_framework.c
 *   @brief Performance display framework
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

/*-------------------------------------------------------------------------------------	TYPE	*/
struct _perf_context
{
	size_t num_bytes;		//	size in bytes
	uint8_t *text;
	uint8_t *enc_text;
	size_t enc_len;
	struct perf_cipher cipher[MAX_NR_CIPHER];
	int count_eval[MAX_NR_CIPHER];

	uint32_t _current_cipher;
	size_t _max_num_bytes;	//	largest corpus file size
	char _buffer[BUFSIZ];
	char *label;		//	label of the file we are reading from 

	//	statistics over the iterations of the CURRENT file (reset per file)
	int		_stat_n[MAX_NR_CIPHER];
	double	_stat_sum[MAX_NR_CIPHER];		//	sum of per-call elapsed times, seconds
	double	_stat_sumsq[MAX_NR_CIPHER];	//	sum of squares, s^2
	double	_stat_min[MAX_NR_CIPHER];		//	best-case (minimum) per-call time, seconds
	double	_stat_max[MAX_NR_CIPHER];		//	best-case (minimum) per-call time, seconds
};

/*-------------------------------------------------------------------------------------	LOCAL VARIABLES	*/
static bool  header_done = false;

/*-------------------------------------------------------------------------------------	INLINE	*/
static inline void _reset_print_line( struct _perf_context *const ctx )
{
	char tmp1[50] = { 0 };

	if( ctx->_max_num_bytes < 1024 )
		sprintf( tmp1 , "(%dB)" , (int)ctx->_max_num_bytes );
	else if( ctx->_max_num_bytes < 1024 * 1024 )
		sprintf( tmp1 , "(%dKB)" , (int)((ctx->_max_num_bytes + 1023) / 1024) );
	else
		sprintf( tmp1 , "(%.1fMB)" , (double)ctx->_max_num_bytes / (1024.0 * 1024.0) );

	const char *name = (ctx->label != NULL) ? ctx->label : ctx->cipher[ctx->_current_cipher].name;
	char tmp[50] = { 0 };
	sprintf( tmp , "%-20.20s %10.10s" , name ? name : "?" , tmp1 );

	memset( ctx->_buffer , 0 , sizeof( ctx->_buffer ) );
	sprintf( ctx->_buffer , " %-31.31s " , tmp );
	putchar( '\n' );
	fputs( ctx->_buffer , stdout );
}

/*-------------------------------------------------------------------------------------	LOCAL FUNCTIONS	*/
static void _get_fenecs_params( struct _perf_context *const ctx , const int slot , struct fenecs_rd_params *param )
{
	memset( param , 0 , sizeof( struct fenecs_rd_params ) );

	uint64_t pwd[7] = { 1,2,3,4,5,6,7 };
	HFENECS hf = fenecs_create( ctx->cipher[slot].ftype );
	fenecs_read( hf , pwd , ctx->text , ctx->num_bytes );
	fenecs_ioctl( hf , FNC_IOCTL_GET_RD_PARAMS , param , sizeof( struct fenecs_rd_params ) );
	fenecs_close( &hf );
}
static void _eval_result( struct _perf_context *const ctx , const double elapsed_sec )
{
	if( elapsed_sec > 1e-9 )
	{
		ctx->_stat_n[ctx->_current_cipher] += 1;
		ctx->_stat_sum[ctx->_current_cipher] += elapsed_sec;
		ctx->_stat_sumsq[ctx->_current_cipher] += elapsed_sec * elapsed_sec;
		if( ctx->_stat_min[ctx->_current_cipher] == 0.0 || elapsed_sec < ctx->_stat_min[ctx->_current_cipher] )
			ctx->_stat_min[ctx->_current_cipher] = elapsed_sec;
		if( ctx->_stat_max[ctx->_current_cipher] == 0.0 || elapsed_sec > ctx->_stat_max[ctx->_current_cipher] )
			ctx->_stat_max[ctx->_current_cipher] = elapsed_sec;
	}

	//	console: live cell for this rep
	char tmp[20] = { 0 };
	format_elapsed_time( elapsed_sec * 1000 , tmp , sizeof( tmp ) );
	char tmp2[20] = { 0 };
	sprintf( tmp2 , "| % 15s " , tmp );
	fputs( tmp2 , stdout );
	for( int j = 0 ; j < (int)strlen( tmp2 ) ; j++ )
		putchar( '\b' );

	//	trace: full per-rep record
	trace_fmt( ", { rep %d/%d, %llu B, %.6f s, %8.2f MB/s }"
		, ctx->count_eval[ctx->_current_cipher] , (int)ctx->cipher[ctx->_current_cipher].iterations , (unsigned long long)ctx->num_bytes
		, elapsed_sec , (elapsed_sec > 1e-9) ? ((double)ctx->num_bytes / 1048576.0) / elapsed_sec : 0.0 );
}
static void perf_report( const struct perf_context *const context , const int n )
{
	struct _perf_context *ctx = (struct _perf_context *)context;

	MAKE_DIR( "report" );
	FILE *const fd = fopen( PERF_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		if( !header_done )
		{
			fprintf( fd , " ------------------------------------------------------------------------------------------\n" );
			fprintf( fd , " Input     : each corpus file in its totality; rand_encrypt(): fresh key per call\n" );
			fprintf( fd , " Rows      : done/total , Avg. msec , Variance (ms^2) , Throughput (MB/s) , Latency (best msec)\n" );
			fprintf( fd , " ------------------------------------------------------------------------------------------\n" );

			fprintf( fd , " %-30.30s |" , "File" );
			for( int i = 0 ; i < MAX_NR_CIPHER ; i++ )
				fprintf( fd , " %15.15s |" , ctx->cipher[i].name );
			fprintf( fd , "\n %-30.30s" , "------------------------------" );
			for( int i = 0 ; i < MAX_NR_CIPHER ; i++ )
				fprintf( fd , "-|----------------" );
			fprintf( fd , "\n" );

			header_done = true;
		}
		//	done/total row
		{
			char tmp[10] = { 0 };
			if( ctx->_max_num_bytes < 1024 )
				sprintf( tmp , "(%dB)" , (int)ctx->_max_num_bytes );
			else if( ctx->_max_num_bytes < 1024 * 1024 )
				sprintf( tmp , "(%dKB)" , (int)((ctx->_max_num_bytes + 1023) / 1024) );
			else
				sprintf( tmp , "(%.1fMB)" , (double)ctx->_max_num_bytes / (1024.0 * 1024.0) );
			fprintf( fd , " %-21.21s %8.8s" , ctx->label , tmp );
		}
		for( int i = 0 ; i < sizeof( ctx->count_eval ) / sizeof( ctx->count_eval[0] ) ; i++ )
		{
			char cell[24] = { 0 };
			snprintf( cell , sizeof( cell ) , "%d/%d" , ctx->count_eval[i] , (int)ctx->cipher[i].iterations );
			fprintf( fd , " | %15.15s" , cell );
		}
		fprintf( fd , "\n" );

		fprintf( fd , " %30.30s" , "Param (diff/Perm,Feistel-fbb)" );
		for( int i = 0 ; i < 3 ; i++ )
		{
			char cell[24] = { 0 };
			struct fenecs_rd_params param = { 0 };
			_get_fenecs_params( ctx , i , &param );
			sprintf( cell , "%d/%d,]%d/%d]-%d"
				, param.diffusion_rate , param.permutation_rate
				, param.feistel_floor , param.feistel_cap , param.feistel_block_byte );
			fprintf( fd , " | %15.15s" , cell );
		}
		fprintf( fd , "\n" );

		//	statistic rows
		static const char *rows[] = { "Avg. msec" , "Variance" , "Throughput (MB/s)" , "Latency" };
		for( int row = 0 ; row < 4 ; row++ )
		{
			fprintf( fd , " %30.30s" , rows[row] );
			for( int i = 0 ; i < n ; i++ )
			{
				char cell[24] = { 0 };
				if( ctx->_stat_n[i] > 0 )
				{
					const double avg = ctx->_stat_sum[i] / (double)ctx->_stat_n[i];
					if( row == 0 )
						format_elapsed_time( avg * 1000.0 , cell , sizeof( cell ) );
					else if( row == 1 )
					{
						double v = 0.0;
						if( ctx->_stat_n[i] > 1 )
							v = (ctx->_stat_sumsq[i] - (double)ctx->_stat_n[i] * avg * avg) / (double)(ctx->_stat_n[i] - 1);
						snprintf( cell , sizeof( cell ) , "%15.3g" , v * 1e6 );
					}
					else if( row == 2 )
						snprintf( cell , sizeof( cell ) , "%15.2f" , (double)ctx->num_bytes / 1048576.0 / avg );
					else
						format_elapsed_time( ctx->_stat_min[i] * 1000.0 , cell , sizeof( cell ) );
				}
				fprintf( fd , " | %15.15s" , cell );
			}
			fprintf( fd , "\n" );
		}
		fclose( fd );
	}
}

/*-------------------------------------------------------------------------------------	API	*/
const struct perf_context *const perf_init( const int fid , const char *const filename , const size_t flen )
{
	struct _perf_context *ctx = (struct _perf_context *)calloc( 1 , sizeof( struct _perf_context ) );
	if( ctx == NULL )
		return NULL;

	ctx->_max_num_bytes = ctx->num_bytes = flen;
	ctx->text = (uint8_t *)malloc( ctx->_max_num_bytes + 256 );
	ctx->enc_text = (uint8_t *)malloc( ctx->_max_num_bytes + 256 );
	if( ctx->text == NULL || ctx->enc_text == NULL )
	{
		free( ctx->text ); free( ctx->enc_text ); free( ctx );
		return NULL;
	}

	ctx->label = (char *)filename;		/* valid before the first file arrives */
	if( strrchr( filename , '\\' ) != NULL )
		ctx->label = strrchr( filename , '\\' ) + 1;
	if( strrchr( filename , '/' ) != NULL )
		ctx->label = strrchr( filename , '/' ) + 1;

	//	load the input — corpus in totality through the corpus access; fallback: generated
	memset( ctx->text , 0 , ctx->_max_num_bytes );	/* +256: stream ciphers read the slack */
	if( corpus_perf_fill_hook != NULL )
		ctx->num_bytes = corpus_perf_fill_hook( ctx->text , ctx->_max_num_bytes );
	else
	{
		static size_t count = 0;
		if( count++ % 3 == 0 )
			generate_balanced_input( ctx->text , ctx->num_bytes );
		else
			fill_random( ctx->text , ctx->num_bytes );
	}

	trace_fmt( "\n%s" , ctx->_buffer );

	_reset_print_line( ctx );

	return (struct perf_context *)ctx;
}

void perf_start( const struct perf_context *const context , const struct perf_cipher cipher )
{
	struct _perf_context *ctx = (struct _perf_context *)context;

	ctx->_current_cipher = cipher.slot;
	ctx->cipher[ctx->_current_cipher] = cipher;
	ctx->cipher[ctx->_current_cipher] = cipher;

	trace_fmt( "\n    %s" , ctx->cipher[ctx->_current_cipher].name );

	//	new file: iteration counter and statistics restart
	ctx->count_eval[ctx->_current_cipher] = 0;
	ctx->_stat_n[ctx->_current_cipher] = 0;
	ctx->_stat_sum[ctx->_current_cipher] = ctx->_stat_sumsq[ctx->_current_cipher] = ctx->_stat_min[ctx->_current_cipher] = 0.0;
}

bool perf_encode( const struct perf_context *const context )
{
	bool ans = false;
	struct _perf_context *ctx = (struct _perf_context *)context;
	const int done = ctx->count_eval[ctx->_current_cipher];

	if( done < ctx->cipher[ctx->_current_cipher].iterations )
	{
		ctx->count_eval[ctx->_current_cipher] = done + 1;
		ctx->enc_len = ctx->num_bytes + 256;
		memset( ctx->enc_text , 0 , ctx->enc_len );

		struct platform_timer timer = { 0 };
		platform_timer_init( &timer );
		rand_encrypt( ctx->cipher[ctx->_current_cipher].ftype , ctx->text , ctx->num_bytes , ctx->enc_text , &ctx->enc_len );
		const double dt = platform_timer_elapsed_msecs( &timer ) / 1000.0;

		_eval_result( ctx , dt );

		ans = true;
	}
	else
		ctx->enc_len = 0;

	return ans;
}

void perf_end( const struct perf_context *const context )
{
	struct _perf_context *ctx = (struct _perf_context *)context;

	for( int j = 0 ; j < strlen( ctx->_buffer ) ; j++ )
		putchar( '\b' );

	char tmp[20] = { 0 };
	const double secs = (ctx->_stat_n[ctx->_current_cipher] > 0)
		? (ctx->_stat_sum[ctx->_current_cipher] / (double)ctx->_stat_n[ctx->_current_cipher]) * 1000.0
		: 0.0;
	format_elapsed_time( secs , tmp , sizeof( tmp ) );
	char tmp2[20] = { 0 };
	sprintf( ctx->_buffer + strlen( ctx->_buffer ) , "| % 15s " , tmp );
	fputs( ctx->_buffer , stdout );
}
void perf_free( const struct perf_context *const context )
{
	perf_report( context , MAX_NR_CIPHER );

	struct _perf_context *ctx = (struct _perf_context *)context;

	free( ctx->text );
	free( ctx->enc_text );
	free( ctx );
}

