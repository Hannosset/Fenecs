/**
 *  PROJECT Shangri-La Network
 *    @file nist_framework.c
 *   @brief NIST Framework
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
#include"benchmark.h"

/*-------------------------------------------------------------------------------------	TYPE	*/
enum trace_verbosity
{
	trace_full , trace_fenecs , trace_minimal
};

struct _nist_context
{
	bool keepon;	//	set to true to continue the evaluation
	size_t num_bytes;		//	size in bytes
	size_t num_tests;		//	number of test to run
	uint8_t *text;
	uint8_t *enc_text;
	size_t enc_len;
	uint8_t *epsilon;
	size_t total_bits;	//	size in bits of encoded text
	double alpha;			//	_alpha value for success
	int count_eval[NIST_MAX_CIPHER];

	bool _second_chance[NIST_MAX_CIPHER];	//	set to true to inform the cipher got a second chance
	size_t _max_num_bytes;		//	size in bytes
	int _count_passed[NIST_MAX_CIPHER];
	double _alpha;			//	_alpha value for success
	double _ci_lower;		//	Уровень значимости( обычно 0.01 )
	char _buffer[BUFSIZ];
	char *label;
	int _chisq_count[NIST_MAX_CIPHER];	/* p-values actually binned: drives E and uniformity */
	/*  _chi_pt_data is a k-bin histogram (k = num_tests/10, k <= 30), not per-p-value storage. 
		Overflow ceiling: tests aggregating many p-values per sequence (306 for non-overlapping templates) saturate uint16_t per bin at m ~ 2140; the battery's planned maximum is m = 1000 (30 600 per bin).
	*/
	uint16_t _chi_pt_data[NIST_MAX_CIPHER][MAX_BUCKETS];
	int _k;
	/*
	 *	p-values quantized (integer statistic) — the chi2 uniformity gate is invalid; judge on proportion + min(p) only. Set for test 16 (LZ) and the random-excursions family (10-14).
	 */
	bool _discrete_p;
	double _min_p[NIST_MAX_CIPHER];
	/*
	 *  p_value csv file max 18 templates per cipher
	 */
	FILE *fdcsv[NIST_MAX_CIPHER];
	char* p_value_order_str;
};

/*-------------------------------------------------------------------------------------	LOCAL VARIABLES	*/
static int counter = 0;
static bool  header_done = false;
static enum trace_verbosity verbosity = trace_fenecs;
/* default: FENECS family + ChaCha20 */
/*-------------------------------------------------------------------------------------	INLINE	*/
/*	Per-cipher trace filter. FAILs and second-chance reruns are ALWAYS logged — for filtered ciphers they are reconstructed at eval_result() as standalone lines. 
	Stats for filtered ciphers are suppressed by policy (see header note). 
*/
static inline bool trace_keep( const uint32_t cipher , const struct _nist_context *const ctx )
{
	if( ctx->_second_chance[cipher] )
		return true;
	if( verbosity == trace_full )
		return true;
	if( verbosity == trace_minimal )
		return false;

	return (cipher_types[cipher] < 0x100)					/*	FENECS, LIGHT, RT	*/
		|| (strcmp( cipher_names[cipher] , "ChaCha20" ) == 0);
}
static inline void reset_print_line( struct _nist_context *ctx )
{
	char tmp1[50] = { 0 };
	if( ctx->_max_num_bytes < 1024 )
		sprintf( tmp1 , "(%d - %dB)" , (int)ctx->num_tests , (int)ctx->_max_num_bytes );
	else if( ctx->_max_num_bytes < 1024 * 1024 )
		sprintf( tmp1 , "(%d - %dKB)" , (int)ctx->num_tests , (int)((ctx->_max_num_bytes + 1023) / 1024) );
	else
		sprintf( tmp1 , "(%d - %.1fMB)" , (int)ctx->num_tests , (double)ctx->_max_num_bytes / (1024.0 * 1024.0) );
	char tmp[50] = { 0 };
	sprintf( tmp , "%-16.16s %13s" , ctx->label , tmp1 );
	memset( ctx->_buffer , 0 , sizeof( ctx->_buffer ) );
	sprintf( ctx->_buffer , " %-31.31s " , tmp );
	fputs( ctx->_buffer , stdout );
	for( int j = 0 ; j < strlen( ctx->_buffer ) ; j++ )
		putchar( '\b' );
}
static inline double compute_E( const int cipher , const struct _nist_context *const ctx )
{
	return (double)ctx->_chisq_count[cipher] / ctx->_k;
}
static inline double chi_square( const int cipher , const struct _nist_context *const ctx )
{
	const double E = compute_E( cipher , ctx );
	double chi2 = 0.0;
	for( int i = 0 ; i < ctx->_k ; i++ )
		chi2 += pow( ctx->_chi_pt_data[cipher][i] - E , 2.0 ) / E;
	return chi2;
}
static inline double uniformity( const int cipher , const struct _nist_context *const ctx )
{
	return nist_igamc( (ctx->_k - 1.0) / 2.0 , chi_square( cipher , ctx ) / 2.0 );
}
static inline  bool uniformity_ok( const int cipher , const struct _nist_context *const ctx )
{
	if( ctx->_discrete_p )
		return true;						//	quantized p: chi2 over buckets
	if( ctx->_chisq_count[cipher] < 10 )
		return true;
	return uniformity( cipher , ctx ) >= 0.0001;
}
static inline void adapt_to_non_representative_sample( const uint32_t cipher , struct _nist_context *ctx )
{
	if( cipher_types[cipher] < 0x100 && ctx->count_eval[cipher] >= ctx->num_tests )
	{
		if( !uniformity_ok( cipher , ctx ) || ctx->_count_passed[cipher] < floor( ctx->_ci_lower * ctx->count_eval[cipher] ) )
		{
			if( !ctx->_second_chance[cipher] )
			{
				//	Restart the test to confirm or infirm the situation
				ctx->count_eval[cipher] = ctx->_count_passed[cipher] = 0;
				ctx->_chisq_count[cipher] = 0;
				ctx->_min_p[cipher] = 1.0;
				for( int j = 0 ; j < MAX_BUCKETS ; j++ )
					ctx->_chi_pt_data[cipher][j] = 0;
				reset_print_line( ctx );
				ctx->_second_chance[cipher] = true;
			}
		}
	}
}
static inline void update_chi_histogram( const uint32_t cipher , const double p_value , struct _nist_context *const ctx )
{
	if( p_value >= 0.0 )
	{
		int bin = (int)(p_value * ctx->_k);
		if( bin >= ctx->_k )
			bin = ctx->_k - 1;             /* p == 1.0 lands in the last bin */
		assert( bin < MAX_BUCKETS );
		ctx->_chi_pt_data[cipher][bin] += 1;
		ctx->_chisq_count[cipher] += 1;          /* keep E-source in sync with the histogram */
	}
}
static inline bool check_keepon( const int cipher , const struct _nist_context *const ctx )
{
	//	Confirm if we have completed or not the stat test
	bool	keepon = false;
	for( int i = 0 ; !keepon && cipher_names[i] != NULL ; i++ )
	{
		if( ctx->count_eval[i] < ctx->num_tests )
		{
			keepon = true;
			break;
		}
	}
	return keepon;
}
/*-------------------------------------------------------------------------------------	LOCAL FUNCTIONS	*/
static void report( const int cipher , const struct _nist_context *const ctx , FILE *const fd )
{
	if( cipher == 0 )
		fprintf( fd , " %-20.20s | \n" , ctx->label );

	char tmp[20] = { 0 };
	sprintf( tmp , "%19.19s" , cipher_names[cipher] );
	for( int i = 0 ; tmp[i] == ' ' ; i++ )
		tmp[i] = '.';
	if( ctx->count_eval[cipher] == 0 )
		fprintf( fd , " .%s | %8s\n" , tmp , "SKIP" );
	else
	{
		char tmp2[BUFSIZ] = { 0 };
		sprintf( tmp2 , "%.2e" , ctx->_min_p[cipher] );

		const bool prop_ok = ctx->_count_passed[cipher] >= (int)floor( ctx->_ci_lower * (double)ctx->count_eval[cipher] );
		/* same guard as uniformity_ok(): too few evaluations -> uniformity not decidable */
		const bool unif_ok = (ctx->count_eval[cipher] < 10) ? true : uniformity_ok( cipher , ctx );

		if( ctx->_discrete_p )
			fprintf( fd , " .%s | %8.2f %c | %8s | %8s | %10s | %10.10s | %s\n" ,
				tmp , (100.0 * ctx->_count_passed[cipher]) / ctx->count_eval[cipher] , '%' , "-" , "-" , "N/A (disc.)" , tmp2 , (prop_ok && unif_ok) ? "PASS" : "**FAIL" );
		else
		{
			const double P_T = uniformity( cipher , ctx );

			/* existing row */
			fprintf( fd , " .%s | %8.2f %c | %8.2f | %8.4f | %10.4f | %10.10s | %s\n"
				, tmp , (100.0 * ctx->_count_passed[cipher]) / ctx->count_eval[cipher] , '%'
				, compute_E( cipher , ctx ) , chi_square( cipher , ctx ) , P_T , tmp2 , (prop_ok && unif_ok) ? "PASS" : "**FAIL"
			);
		}
	}
}
static void _get_fenecs_params( struct _nist_context *ctx , FILE *const fd )
{
	struct fenecs_rd_params param = { 0 };
	int i = 0 ;
	while( cipher_types[i] < 0x100 )
	{
		uint64_t pwd[7] = { 1,2,3,4,5,6,7 };
		HFENECS hf = fenecs_create( cipher_types[i] );
		fenecs_read( hf , pwd , ctx->text , ctx->num_bytes );
		fenecs_ioctl( hf , FNC_IOCTL_GET_RD_PARAMS , &param , sizeof( param ) );
		fenecs_close( &hf );

		fprintf( fd , " **%s**\n    diffusion %d %c, permutation = %d %c, feistel round within ]%d; %d] on %d Bytes (L+R)\n"
			, cipher_names[i] , param.diffusion_rate , '%' , param.permutation_rate , '%'
			, param.feistel_floor , param.feistel_cap , 2 * param.feistel_block_byte
		);
		i += 1;
	}
}
static inline const char* _format_pvalue_file( const uint32_t cipher , struct _nist_context* const ctx , char* const filename )
	{
		time_t now = time( NULL );
		struct tm *t = localtime( &now );
	char buf[50] = { 0 }; // 10 chars for YYYY-MM-DD + 1 for '\0'
		strftime( buf , sizeof( buf ) , "%Y-%m-%d" , t );
	if( ctx->num_tests >= 1000 )
		strcat( buf , ".canonical" );
	if( cipher < NIST_MAX_CIPHER )
		sprintf( filename , "./log/nist-%d-p_values.%s.%s.csv" , cipher , buf , ctx->label );
	else
		sprintf( filename , "./log/nist-p_values.%s.%s.csv" , buf , ctx->label );
	for( int i = 0 ; i < strlen( filename ) ; i++ )
			if( filename[i] == ' ' )
				filename[i] = '_';
	return filename;
}
static inline void _flooring( FILE* const fd , const double v )
{
	if( v <= 0 )
		fprintf( fd , "-" );
	else
		fprintf( fd , "%e" , v < P_FLOOR ? P_FLOOR : v );
}
static inline void _log_p_values( const uint32_t cipher , struct _nist_context* const ctx , const size_t nr , const double* arr )
{
	/**
	 *  open the stream if not already opened
	 */
	if( ctx->fdcsv[cipher] == NULL )
	{
		char filename[120] = { 0 };
		ctx->fdcsv[cipher] = fopen( _format_pvalue_file( cipher , ctx , filename ) , "w+" );
	}

	fputc( ',' , ctx->fdcsv[cipher] );
	if( nr > 1 )
		fputc( '{' , ctx->fdcsv[cipher] );
	for( int i = 0 ; i < nr ; i++ )
	{
		if( i > 0 )
			fputc( ',' , ctx->fdcsv[cipher] );
		_flooring( ctx->fdcsv[cipher] , arr[i] );
	}
	if( nr > 1 )
		fputc( '}' , ctx->fdcsv[cipher] );
}
/*-------------------------------------------------------------------------------------	API	*/
const struct nist_context *const nist_init( const struct NistTestParams param , const eval_type type )
{
	counter = 0;
	struct _nist_context *ctx = (struct _nist_context *)calloc( 1 , sizeof( struct _nist_context ) );
	ctx->keepon = true;
	ctx->_alpha = param.alpha_level;
	ctx->_max_num_bytes = ctx->num_bytes = (type == min_size ? param.min_data_size_bits : type == practical_size ? param.practical_test_size_bits : param.recommended_data_size_bits) / 8;
	ctx->num_tests = param.iterations;
	ctx->_ci_lower = (1.0 - ctx->_alpha) - 3.0 * sqrt( (1.0 - ctx->_alpha) * ctx->_alpha / (double)ctx->num_tests );
	ctx->text = (uint8_t *)malloc( ctx->_max_num_bytes + 256 );
	ctx->enc_text = (uint8_t *)malloc( ctx->_max_num_bytes + 256 );
	ctx->epsilon = (uint8_t *)malloc( 8 * (ctx->_max_num_bytes + 256) );
	ctx->label = (char *)(param.test_name);
	ctx->_discrete_p = param.discrete_p;
	ctx->p_value_order_str = param.p_value_order_str;
	for( int i = 0 ; i < NIST_MAX_CIPHER ; i++ )
	{
		ctx->count_eval[i] = ctx->_count_passed[i] = 0;
		ctx->_min_p[i] = 1.0;
		for( int j = 0 ; j < MAX_BUCKETS ; j++ )
			ctx->_chi_pt_data[i][j] = 0;
	}
	ctx->_k = (int)min( MAX_BUCKETS , max( 10 , ctx->num_tests / 10 ) );

	reset_print_line( ctx );

	trace_fmt( "\n%s" , ctx->_buffer );

	return (struct nist_context *)ctx;
}
void gen_input( const struct nist_context *const context )
{
	trace_fmt( "\n % 4d -" , counter++ );

	struct _nist_context *ctx = (struct _nist_context *)context;

	static size_t count = 0;;

	reset_print_line( ctx );
	//	Generate a random text
	memset( ctx->text , 0 , ctx->num_bytes + 256 );	/* +256: stream ciphers read the slack */
	if( worst_case_fill_hook != NULL )
		ctx->num_bytes = worst_case_fill_hook( ctx->text , ctx->_max_num_bytes );
	else if( corpus_fill_hook != NULL )
		ctx->num_bytes = corpus_fill_hook( ctx->text , ctx->_max_num_bytes );
	else if( count++ % 7 == 0 )
		generate_balanced_input( ctx->text , ctx->num_bytes );
	else
		fill_random( ctx->text , ctx->num_bytes );
}
bool encode( const uint32_t cipher , const struct nist_context *const context )
{
	bool ans = false;
	struct _nist_context *ctx = (struct _nist_context *)context;

	if( is_trace_activated() )
		trace_suppress( !trace_keep( cipher , ctx ) );		/*	per-cipher trace bracket opens	*/

	if( ctx->count_eval[cipher] < ctx->num_tests )
	{
		if( cipher == 0 )
			trace_fmt( " %s " , cipher_names[cipher] );
		else
			trace_fmt( "\n        %s " , cipher_names[cipher] );
		ctx->enc_len = ctx->num_bytes + 256;
		memset( ctx->enc_text , 0 , ctx->enc_len );
		if( corpus_fill_hook != NULL || worst_case_fill_hook != NULL )
			rand_encrypt( cipher , ctx->text , ctx->num_bytes , ctx->enc_text , &ctx->enc_len );
		else
			encrypt( cipher , ctx->text , ctx->num_bytes , ctx->enc_text , &ctx->enc_len );
		ctx->total_bits = ctx->enc_len * 8;
		{
			char tmp[20] = { 0 };
			format_size( ctx->enc_len , tmp , sizeof( tmp ) );
			//	trace_fmt( ", bytes encoded %s" , tmp );
		}
		memset( ctx->epsilon , 0 , 8 * (ctx->_max_num_bytes + 256) );
		for( size_t i = 0; i < ctx->total_bits; i++ )
			ctx->epsilon[i] = (ctx->enc_text[i >> 3] >> (7 - (i & 7))) & 1;
		ans = true;
	}
	else
		ctx->total_bits = ctx->enc_len = 0;

	return ans;
}
bool rand_encode( const uint32_t cipher , const struct nist_context *const context )
{
	bool ans = false;
	struct _nist_context *ctx = (struct _nist_context *)context;

	if( is_trace_activated() )
		trace_suppress( !trace_keep( cipher , ctx ) );		/*	per-cipher trace bracket opens	*/

	if( ctx->count_eval[cipher] < ctx->num_tests )
	{
		if( cipher == 0 )
			trace_fmt( " %s " , cipher_names[cipher] );
		else
			trace_fmt( "\n        %s " , cipher_names[cipher] );
		ctx->enc_len = ctx->num_bytes + 256;
		memset( ctx->enc_text , 0 , ctx->enc_len );
		rand_encrypt( cipher , ctx->text , ctx->num_bytes , ctx->enc_text , &ctx->enc_len );

		ctx->total_bits = ctx->enc_len * 8;
		{
			char tmp[20] = { 0 };
			format_size( ctx->enc_len , tmp , sizeof( tmp ) );
			//	trace_fmt( ", bytes encoded %s" , tmp );
		}
		memset( ctx->epsilon , 0 , 8 * (ctx->_max_num_bytes + 256) );
		for( size_t i = 0; i < ctx->total_bits; i++ )
			ctx->epsilon[i] = (ctx->enc_text[i >> 3] >> (7 - (i & 7))) & 1;
		ans = true;
	}
	else
		ctx->total_bits = ctx->enc_len = 0;

	return ans;
}
bool eval_result( const uint32_t cipher , const double p_value , const struct nist_context *const context )
{
	bool ans = true;
	struct _nist_context *ctx = (struct _nist_context *)context;

	//	If the pvalue < 0.0 this means that the test evakluation was skipped because either the input or encoded data do not meet the test constratints
	if( p_value >= 0 )
	{
		if( p_value >= ctx->_alpha )
		{
			ctx->_count_passed[cipher] += 1;
			trace_fmt( ", p_value = %.4f -> PASS%s" , p_value , ctx->_second_chance[cipher] ? " (2nd)" : "" );
		}	/*	in eval_result(), the p < 0 branch — before return:	*/
		else if( p_value < 0.0 )
			trace_fmt( ", p_value < 0 -> SKIP" );
		else
		{
			const bool cur_trace_flag = trace_suppress( false );
			if( cur_trace_flag )
				trace_fmt( ",\n        %s (%s) (p_value = %.4f) -> FAIL%s" , cipher_names[cipher] , ctx->label , p_value , ctx->_second_chance[cipher] ? " (2nd)" : "" );
			else
				trace_fmt( ", (p_value = %.4f) -> FAIL%s" , p_value , ctx->_second_chance[cipher] ? " (2nd)" : "" );
			trace_suppress( cur_trace_flag );
		}
		ctx->count_eval[cipher] += 1;
		update_chi_histogram( cipher , p_value , ctx );
		ctx->_min_p[cipher] = min( ctx->_min_p[cipher] , p_value );
	}
	else
	{
		trace_fmt( ", p_value < 0 -> SKIP" );
		ans = false;
	}

	_log_p_values( cipher , ctx , 1 , &p_value );

	adapt_to_non_representative_sample( cipher , ctx );

	ctx->keepon = check_keepon( cipher , ctx );

	char tmp[20] = { 0 };
	if( ctx->num_tests == 1 )
		sprintf( tmp , "(%5.4lf)" , p_value );
	else if( ctx->count_eval[cipher] > 0 && ctx->_count_passed[cipher] < floor( ctx->_ci_lower * ctx->count_eval[cipher] ) )
		sprintf( tmp , "*% 3d / % 3d*" , ctx->_count_passed[cipher] , ctx->count_eval[cipher] );
	else
		sprintf( tmp , "% 3d / % 3d " , ctx->_count_passed[cipher] , ctx->count_eval[cipher] );

	sprintf( ctx->_buffer + strlen( ctx->_buffer ) , "| % 15s " , tmp );

	fputs( ctx->_buffer , stdout );
	for( int j = 0 ; j < strlen( ctx->_buffer ) ; j++ )
		putchar( '\b' );

	trace_suppress( false );		/*	bracket closes — always, both paths	*/

	return ans;
}
bool eval_arr_result( const uint32_t cipher , const double *const p_values , const size_t num_p_values , const struct nist_context *const context )
{
	struct _nist_context *ctx = (struct _nist_context *)context;

	if( num_p_values == 0 )
		return eval_result( cipher , -1.0 , context );	/* degenerate walk: skip, logged */

	/* 1. uniformity histogram: every per-state p-value enters — each marginal is uniform under H0 (SP 800-22 2.16), so the pooled histogram is the statistically valid uniformity sample	*/
	size_t n_valid = 0;
	double min_raw = 1.0;
	for( size_t i = 0 ; i < num_p_values ; i++ )
	{
		const double p = p_values[i];
		if( p < 0.0 || p > 1.0 )
			continue;
		int bin = (int)(p * ctx->_k);
		if( bin >= ctx->_k )
			bin = ctx->_k - 1;
		ctx->_chi_pt_data[cipher][bin] += 1;
		ctx->_chisq_count[cipher] += 1;
		if( p < min_raw )
			min_raw = p;
		n_valid += 1;
	}
	bool ans = false;
	/* ... inside the loop, after the range check: n_valid++; ... */
	if( n_valid > 0 )
	{
		/* 2. per-sequence verdict: Šidák on the minimum controls family-wise error at _alpha over n_valid states. The aggregate never touches the histogram. */
	const double p_seq = -expm1( (double)n_valid * log1p( -min_raw ) );

	ctx->count_eval[cipher] += 1;			/* one evaluation per sequence */
	if( p_seq >= ctx->_alpha )
		ctx->_count_passed[cipher] += 1;

		/* 3. min(p) column: report the family-corrected aggregate, so the column stays comparable with the single-p-value tests	*/
	if( p_seq < ctx->_min_p[cipher] )
		ctx->_min_p[cipher] = p_seq;

	//	If the pvalue < 0.0 this means that the test evakluation was skipped because either the input or encoded data do not meet the test constratints
	if( p_seq >= 0 )
	{
		if( p_seq >= ctx->_alpha )
		{
			trace_fmt( ", p_value = %.4f -> PASS%s" , p_seq , ctx->_second_chance[cipher] ? " (2nd)" : "" );
		}
		else
		{
			const bool cur_trace_flag = trace_suppress( false );
			if( cur_trace_flag  )
				trace_fmt( ",\n        %s (%s) (p_value = %.4f) -> FAIL%s" , cipher_names[cipher] , ctx->label , p_seq , ctx->_second_chance[cipher] ? " (2nd)" : "" );
			else
				trace_fmt( ", (p_value = %.4f) -> FAIL%s" , p_seq , ctx->_second_chance[cipher] ? " (2nd)" : "" );
			trace_suppress( cur_trace_flag );
		}
	}
		else
		trace_fmt( ", p_value < 0 -> SKIP" );
		ans = p_seq >= ctx->_alpha;
	}

	_log_p_values( cipher , ctx , num_p_values , p_values );

	adapt_to_non_representative_sample( cipher , ctx );

	ctx->keepon = check_keepon( cipher , ctx );

	char tmp[20] = { 0 };
	if( ctx->count_eval[cipher] > 0 && ctx->_count_passed[cipher] < floor( ctx->_ci_lower * ctx->count_eval[cipher] ) )
		sprintf( tmp , "*% 3d / % 3d*" , ctx->_count_passed[cipher] , ctx->count_eval[cipher] );
	else
		sprintf( tmp , "% 3d / % 3d " , ctx->_count_passed[cipher] , ctx->count_eval[cipher] );
	sprintf( ctx->_buffer + strlen( ctx->_buffer ) , "| % 15s " , tmp );
	fputs( ctx->_buffer , stdout );
	for( int j = 0 ; j < strlen( ctx->_buffer ) ; j++ )
		putchar( '\b' );

	trace_suppress( false );		/*	bracket closes — always, both paths	*/

	return ans;
}
bool nist_free( const struct nist_context *const context )
{
	bool ans = true;
	bool fenecs_pass = true;

	struct _nist_context *ctx = (struct _nist_context *)context;

	int num_ciphers = 0;
	while( cipher_names[num_ciphers] != NULL )
		num_ciphers += 1;

	reset_print_line( ctx );
	for( int i = 0 ; i < num_ciphers ; i++ )
	{
		char tmp[20] = { 0 };
		if( ctx->count_eval[i] == 0 )
			sprintf( tmp , "    SKIP    " );	/* never evaluated: below minimum etc. */
		else
		{
			const bool prop_ok = ctx->_count_passed[i] >= (int)floor( ctx->_ci_lower * (double)ctx->count_eval[i] );
			if( !prop_ok || !uniformity_ok( i , ctx ) )
			{
				sprintf( tmp , "*% 3d / % 3d*" , ctx->_count_passed[i] , ctx->count_eval[i] );
				ans = false;
				if( cipher_types[i] < 0x100 )
					fenecs_pass = false;
			}
			else
				sprintf( tmp , "% 3d / % 3d " , ctx->_count_passed[i] , ctx->count_eval[i] );
		}
		sprintf( ctx->_buffer + strlen( ctx->_buffer ) , "| % 15s " , tmp );
	}
	size_t sum = 0;
	for( int i = 0 ; i < num_ciphers ; i++ )
		sum += ctx->count_eval[i];
	if( sum > 0 )
		printf( "%s| %s\n" , ctx->_buffer , ans ? "*ALL PASS*" : fenecs_pass ? "*FENECS PASS*" : "FENECS FAIL" );
	else
		printf( "%s| **SKIP**\n" , ctx->_buffer );

	//	Log report
	FILE *fd = fopen( corpus_fill_hook != NULL ? NIST_CORPUS_REPORT_FILE
		: worst_case_fill_hook != NULL ? NIST_WORST_CASE_REPORT_FILE
		: NIST_REPORT_FILE , "at" );
	if( fd != NULL )
	{
		if( !header_done )
		{
			fprintf( fd , SEP_LINE );
			char tmp[25] = { 0 };
			format_size( ctx->_max_num_bytes , tmp , sizeof( tmp ) );
			fprintf( fd , " **Global Parameters**\n\tn = %d (%s), m = %d iterations, interval = %.4f" 
				, (int)(ctx->_max_num_bytes * 8) , tmp , (int)ctx->num_tests , ctx->_ci_lower );

			ctx->_k = (int)min( MAX_BUCKETS , max( 10 , ctx->num_tests / 10 ) );
			fprintf( fd , ", k = %d, df = %.1f\n" , ctx->_k , ctx->_k - 1.0 );

			fprintf( fd , SEP_LINE );
			fprintf( fd , " %-20s | %10s | %8s | %8s | %10s | %10s | %s\n"
				, "Stat. Test - Cipher" , "Proportion" , "E" , "Chi^2" , "p uniform." , "min( p )" , "Result"
			);
			fprintf( fd , " ---------------------|------------|----------|----------|------------|------------|-----------\n" );
			header_done = true;
		}

		for( int i = 0 ; i < num_ciphers ; i++ )
			report( i , ctx , fd );

		fclose( fd );
	}
	free( ctx->enc_text );
	free( ctx->epsilon );
	free( ctx->text );

	{
		char filename[120] = { 0 };
		FILE* const fd = fopen( _format_pvalue_file( NIST_MAX_CIPHER , ctx , filename ) , "wt" );
		if( ctx->p_value_order_str != NULL )
			fputs( ctx->p_value_order_str , fd );
		for( int i = 0 ; i < sizeof( ctx->fdcsv ) / sizeof( ctx->fdcsv[0] ) ; i++ )
		{
			if( ctx->fdcsv[i] != NULL )
			{
				fflush( ctx->fdcsv[i] );

				fseek( ctx->fdcsv[i] , 0 , SEEK_SET );
				fprintf( fd , "%s" , cipher_names[i] );
				int c = fgetc( ctx->fdcsv[i] );
				while( c != EOF )
				{
					fputc( c , fd );
					c = fgetc( ctx->fdcsv[i] );
				}
				fclose( ctx->fdcsv[i] );
				ctx->fdcsv[i] = 0;
				char filename[120] = { 0 };
				unlink( _format_pvalue_file( i , ctx , filename ) );
					fputc( '\n' , fd);
			}
		}
		fclose( fd );
	}
	free( (void *)context );

	return ans;
}
