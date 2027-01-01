/**
 *  PROJECT Shangri-La Network
 *    @file report.h
 *   @brief core report interface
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
#ifndef	__REPORT_H_INCLUDED__
#define	__REPORT_H_INCLUDED__

#ifdef __cplusplus
extern "C" {
#endif

	//	-------------------------------------------------------------------------------------	MACRO DEFINITION
#define  SEP_LINE	" ------------------------------------------------------------------------------------------\n"

	//	-------------------------------------------------------------------------------------	TYPES/
	/**
	 *  report_mode — which battery is running. WHAT: tags the provenance header (printed as the report's "Mode" field).
	 *  All batteries share one layout; the mode is identity, not behaviour. USAGE: pass the matching value to report_open().
	 */
	typedef enum
	{
		report_nist , report_corpus , report_worst_case , report_ca , report_di , report_performance
	} report_type;
	//	-------------------------------------------------------------------------------------	INLINES
	static inline const char *report_mode_name( const report_type mode )
	{
		switch( mode )
		{
			case report_nist:		return "standard NIST SP800-22";
			case report_corpus:		return "corpus NIST SP800-22";
			case report_worst_case:	return "worst-case NIST SP800-22";
			case report_ca:			return "cryptanalysis";
			case report_di:			return "design / implementation";
			case report_performance: return "performance benchmark (corpus)";
		}
		return "unknown";
	}
	static inline const char *report_filename( const report_type mode )
	{
		switch( mode )
		{
			case report_nist:		return NIST_REPORT_FILE;
			case report_corpus:		return NIST_CORPUS_REPORT_FILE;
			case report_worst_case:	return NIST_WORST_CASE_REPORT_FILE;
			case report_ca:			return CRYPTANALYSIS_REPORT_FILE;
			case report_di:			return DI_REPORT_FILE;
			case report_performance:	return PERF_REPORT_FILE;
		}
		return "report/report.md";
	}
	static void get_fenecs_params( FILE *const fd , const size_t max_num_bytes )
	{
		char *tmp = (char *)malloc( max_num_bytes );
		if( tmp != NULL )
		{
			struct fenecs_rd_params param = { 0 };
			int i = 0 ;
			while( cipher_types[i] < 0x100 )
			{
				uint64_t pwd[7] = { 1,2,3,4,5,6,7 };
				HFENECS hf = fenecs_create( cipher_types[i] );
				fenecs_read( hf , pwd , tmp , max_num_bytes );
				fenecs_ioctl( hf , FNC_IOCTL_GET_RD_PARAMS , &param , sizeof( param ) );
				fenecs_close( &hf );

				fprintf( fd , " **%s**\n    diffusion %d %c, permutation = %d %c, feistel round within ]%d; %d] on %d Bytes (L+R)\n"
					, cipher_names[i] , param.diffusion_rate , '%' , param.permutation_rate , '%'
					, param.feistel_floor , param.feistel_cap , 2 * param.feistel_block_byte
				);
				_trace_fmt( " **%s**\n    diffusion %d %c, permutation = %d %c, feistel round within ]%d; %d] on %d Bytes (L+R)\n"
					, cipher_names[i] , param.diffusion_rate , '%' , param.permutation_rate , '%'
					, param.feistel_floor , param.feistel_cap , 2 * param.feistel_block_byte
				);
				i += 1;
			}
				free( tmp );
		}
	}
	/**
	 *	WHAT: prints the provenance header at the top of a report file — the fields F-36 asks for: date, version, command, machine, compiler.
	 *	USAGE: call once at battery start, before the first suite runs: 
	 *			FILE *fd = fopen( REPORT_FILE , "at" );
	 *			report_header( fd , "nist standard" );
	 *			... existing per-suite table code unchanged ...
	 *			fclose( fd );
	 *	NOTE: appends — does not truncate. Safe to call on every run.
	 */
	static inline void report_header( const report_type type, const size_t max_num_bytes )
	{
		FILE *const fd = fopen( report_filename( type ) , "wt" );
		if( fd != NULL )
		{
			//if( type != report_corpus )
			{
				char tmp[BUFSIZ] = { 0 };
				fprintf( fd , SEP_LINE );
				fprintf( fd , " Mode      : %s\n" , report_mode_name( type ) );
				_trace_fmt( " Mode      : %s\n" , report_mode_name( type ) );

				time_t t = time( NULL );
				strftime( tmp , sizeof( tmp ) , "%F %T" , localtime( &t ) );
				fprintf( fd , " Run date  : %s\n" , tmp );
				_trace_fmt( " Run date  : %s\n" , tmp );

				fprintf( fd , " Version   : %s\n" , FENECS_VERSION );
				_trace_fmt( " Version   : %s\n" , FENECS_VERSION );

				detect_machine( tmp , sizeof( tmp ) );
				fprintf( fd , " Machine   : %s\n" , tmp );
				_trace_fmt( " Machine   : %s\n" , tmp );

				compiler_id( tmp , sizeof( tmp ) );
				fprintf( fd , " Compiler  : %s\n" , tmp );
				_trace_fmt( " Compiler  : %s\n" , tmp );
			}
			_trace_fmt( SEP_LINE );
			if( max_num_bytes > 0 )
			{
				fprintf( fd , SEP_LINE );
				get_fenecs_params( fd , max_num_bytes );
			}
			fclose( fd );
		}
	}
	static inline void report_trailer( const report_type type )
	{
		FILE *fd = fopen( report_filename( type ) , "at" );
		if( fd != NULL )
		{
			char tmp[BUFSIZ] = { 0 };
			time_t t = time( NULL );
			strftime( tmp , sizeof( tmp ) , "%F %T" , localtime( &t ) );

			fprintf( fd , SEP_LINE );
			fprintf( fd , " Completion date  : %s\n" , tmp );

			_trace_fmt( SEP_LINE );
			_trace_fmt( " Completion date  : %s\n" , tmp );

			fclose( fd );
		}
	}

#ifdef __cplusplus
	}
#endif

#endif	//	__REPORT_H_INCLUDED__
