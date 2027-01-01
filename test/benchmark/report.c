/**
 *  PROJECT Shangri-La Network
 *    @file report.c
 *   @brief Report sink for the batteries — provenance header, verdict tables (staged cells), global min(p) tracking and Wilson-CI aggregate rows, written to stdout and the report file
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

/**
 * -------------------------------------------------------------------------------------	DESCRIPTION
 *  Common reporting module — one implementation, five batteries. PUBLIC SURFACE (report.h): the twelve report_* functions only, each documented there.
 *  PRIVATE (this file): struct report_context, its static instance, and every macro it depends on — callers must not reach into the module state.
 *  Integration points (glue only):
 * 1.  battery main     ->  report_open( mode , report path , trace path , version , cmd )
 *  once per RUN (not per suite) — the suites only emit sections into the already-open file
 * 2.  reset_print_line() ->  report_progress( label , info , 0 , 0 )   [stdout only]
 * 3.  trace fprintf()    ->  report_trace( fmt , ... )      [stdout + trace file]
 * 4.  per verdict table  ->  report_section / report_columns / report_cell / report_row
 *  per verdict row: report_minp( p , cipher , test )
 * 5.  battery main       ->  aggregate rows via report_aggregate_row() , then report_close()
 *  The CA integration sample is ca_01_differential.c (suite 1).
 * -------------------------------------------------------------------------------------	MACRO DEFINITION
 */
#define	REPORT_MAX_COLUMNS	12	//	widest table any battery prints
#define	REPORT_FIELD_SIZE	128	//	header field capacity (version, machine, compiler)
#define	MINP_OWNER_SIZE		96	//	"Cipher / Test" owning the global minimum
#define	WILSON_Z		1.959964	//	two-sided 95%

/*-------------------------------------------------------------------------------------	LOCAL VARIABLES	*/
static struct report_context
{
	FILE *_fd;							//	report file handle (NULL until report_open)
	FILE *_trace;						//	trace file handle (optional, may stay NULL)
	char _path[REPORT_PATH_SIZE];		//	report file path
	report_mode _mode;					//	which battery is running
	time_t _start;						//	run start — provenance + elapsed
	char _version[REPORT_FIELD_SIZE];	//	battery version string or git describe
	char _cmd[REPORT_PATH_SIZE];		//	command line or mode name
	char _machine[REPORT_FIELD_SIZE];	//	best-effort machine id
	char _compiler[REPORT_FIELD_SIZE];	//	compiler id
	char _line[REPORT_LINE_SIZE];		//	staging buffer — every line is built once
	char _cells[REPORT_MAX_COLUMNS][REPORT_CELL_SIZE];	//	staged cell values, one per column
	char _heads[REPORT_MAX_COLUMNS][REPORT_CELL_SIZE];	//	column headers of the active table
	int _label_width;					//	label field width of the active table
	int _columns;						//	active table column count
	int _widths[REPORT_MAX_COLUMNS];	//	stored column widths (separator + rows)
	double _min_p;						//	running global min(p)
	char _min_p_owner[MINP_OWNER_SIZE];	//	"Cipher / Test" owning the min
	int _sc_count;						//	second chances fired this run
} _r = { NULL , NULL , "" , report_nist , 0 , "" , "" , "" , "" , "" , "" , { "" } , { "" } , 0 , 0 , { 0 } , 1.0 , "" , 0 };

/*-------------------------------------------------------------------------------------	LOCAL INLINE	*/
/**
 *  What: writes the staged line to both sinks — stdout and the report file — and
 *  clears the staging buffer. WHY: the one exit path for report lines is what makes display and report inseparable; no other function may fputs to _r._fd.
 */
static inline void emit( void )
{
	fputs( _r._line , stdout );
	if( _r._fd != NULL )
		fputs( _r._line , _r._fd );
	_r._line[0] = '\0';
}
/**
 *  What: builds " %-11s: %s" from a label and a pre-formatted value; NULL value
 *  prints as "-". WHY: shared by report_field() and both the open/close header blocks — one format for every header line.
 */
static inline void field( const char *label , const char *value )
{
	snprintf( _r._line , sizeof( _r._line ) , " %-11s: %s\n" , label , value ? value : "-" );
	emit();
}
/**
 *  What: best-effort machine id — PROCESSOR_IDENTIFIER/OS on Windows, uname
 *  sysname/machine on POSIX, a fixed string elsewhere.
 *  WHY: provenance without external tools; the caller can overwrite the field with one report_field() call when the exact CPU string is wanted.
 */
static void detect_machine( char *dst , const size_t size )
{
#if defined( _WIN32 )
	const char *cpu = getenv( "PROCESSOR_IDENTIFIER" );
	const char *os = getenv( "OS" );
	snprintf( dst , size , "%s / %s" , cpu ? cpu : "unknown CPU" , os ? os : "Windows" );
#elif defined( __unix__ ) || defined( __APPLE__ )
	struct utsname un;
	if( uname( &un ) == 0 )
		snprintf( dst , size , "%s %s" , un.sysname , un.machine );
	else
		snprintf( dst , size , "unknown POSIX" );
#else
	snprintf( dst , size , "unknown platform" );
#endif
}
/**
 *  What: compiler id from the predefined macros — MSVC, clang or gcc version.
 *  WHY: provenance; the optimization-flag class the caller adds via
 *		report_field( "Compiler flags" , ... ) if wanted.
 */
static void compiler_id( char *dst , const size_t size )
{
#if defined( _MSC_VER )
	snprintf( dst , size , "MSVC %d" , _MSC_VER );
#elif defined( __clang__ )
	snprintf( dst , size , "clang %s" , __clang_version__ );
#elif defined( __GNUC__ )
	snprintf( dst , size , "gcc %s" , __VERSION__ );
#else
	snprintf( dst , size , "unknown compiler" );
#endif
}
/**
 *  What: assembles one verdict row into _line from the staged cells — dot-pads
 *  the label to the label width, appends "^" on a second chance (counting it), right-aligns each cell into its stored width, pipe-separated.
 *  WHY: one place owns the row geometry; report_row() only triggers it.
 *  NOTE: the "^" marker is appended BEFORE the dot padding, so a truncated %-*s never cuts the marker off.
 */
static void build_row( const char *label , const bool second_chance )
{
	char lab[REPORT_CELL_SIZE + 2];
	const int lw = _r._widths[0];
	if( second_chance )
		_r._sc_count++;
	int fill = lw - (int)strlen( label ) - ( second_chance ? 1 : 0 );
	if( fill < 0 )
		fill = 0;
	lab[0] = '\0';
	for( int j = 0 ; j < fill ; j++ )
		strcat( lab , "." );
	strcat( lab , label );
	if( second_chance )
		strcat( lab , "^" );
	snprintf( _r._line , sizeof( _r._line ) , " %*s " , lw , lab );	//	right-aligned in the label field, dot-padded
	for( int c = 1 ; c < _r._columns ; c++ )
	{
		char cell[REPORT_LINE_SIZE];
		snprintf( cell , sizeof( cell ) , "%*s " , _r._widths[c] , _r._cells[c] );
		strcat( _r._line , "|" );
		strcat( _r._line , cell );
	}
	strcat( _r._line , "|" );
}

/*-------------------------------------------------------------------------------------	PUBLIC IMPLEMENTATION	*/
/**
 *  What: implements report_open() as documented in report.h — opens both files,
 *  records the run identity, prints the provenance header. WHY: the F-36 provenance fields are generated here, not hand-written later.
 *  NOTE: mode-specific fields (Eval type, Ciphers, corpus composition) are the caller's job, right after this returns.
 */
bool report_open( const report_mode mode , const char *path , const char *trace_path , const char *version , const char *cmd )
{
	if( path == NULL || path[0] == '\0' )
		return false;
	_r._fd = fopen( path , "w" );	//	fail loudly: an unwritable report path must not run headless
	if( _r._fd == NULL )
		return false;
	_r._trace = ( trace_path != NULL && trace_path[0] != '\0' ) ? fopen( trace_path , "w" ) : NULL;
	_r._mode = mode;
	_r._start = time( NULL );
	snprintf( _r._path , sizeof( _r._path ) , "%s" , path );
	snprintf( _r._version , sizeof( _r._version ) , "%s" , version ? version : "unknown" );
	snprintf( _r._cmd , sizeof( _r._cmd ) , "%s" , cmd ? cmd : "-" );
	detect_machine( _r._machine , sizeof( _r._machine ) );
	compiler_id( _r._compiler , sizeof( _r._compiler ) );
	_r._min_p = 1.0;
	_r._min_p_owner[0] = '\0';
	_r._sc_count = 0;
	char stamp[64];
	strftime( stamp , sizeof( stamp ) , "%F %T" , localtime( &_r._start ) );
	report_printf( "================================================================================" );
	report_printf( " FENECS evaluation battery" );
	field( "Run date" , stamp );
	field( "Version" , _r._version );
	field( "Command" , _r._cmd );
	/**
	 *  mode, eval type and cipher list are battery-specific: report_field() after report_open()
	 */
	field( "Machine" , _r._machine );
	field( "Compiler" , _r._compiler );
	return true;
}
/**
 *  What: implements report_close() — sign-off fields, then closes the trace file
 *  and the report file.
 *  WHY: the run's identity ends on the page it started: end stamp, elapsed, global min(p) with its owner, second-chance count, report path.
 */
bool report_close( void )
{
	if( _r._fd == NULL )
		return false;
	const time_t end = time( NULL );
	const long secs = (long)difftime( end , _r._start );
	char stamp[64] , el[32];
	strftime( stamp , sizeof( stamp ) , "%F %T" , localtime( &end ) );
	snprintf( el , sizeof( el ) , "%02ld:%02ld:%02ld" , secs / 3600 , ( secs / 60 ) % 60 , secs % 60 );
	report_printf( "--------------------------------------------------------------------------------" );
	field( "End" , stamp );
	field( "Elapsed" , el );
	char buf[REPORT_LINE_SIZE];
	if( _r._min_p_owner[0] != '\0' )
		snprintf( buf , sizeof( buf ) , "%.3e (%s)" , _r._min_p , _r._min_p_owner );
	else
		snprintf( buf , sizeof( buf ) , "n/a" );
	field( "Min(p)" , buf );
	snprintf( buf , sizeof( buf ) , "%d" , _r._sc_count );
	field( "Second chances" , buf );
	field( "Report" , _r._path );
	if( _r._trace != NULL )
	{
		fclose( _r._trace );
		_r._trace = NULL;
	}
	fclose( _r._fd );
	_r._fd = NULL;
	return true;
}
/**
 *  What: implements report_field() — printf-formatted header field.
 *  WHY: the battery-specific header lines share one format with the fixed ones.
 */
bool report_field( const char *label , const char *fmt , ... )
{
	if( label == NULL || fmt == NULL )
		return false;
	char value[REPORT_LINE_SIZE];
	va_list ap;
	va_start( ap , fmt );
	vsnprintf( value , sizeof( value ) , fmt , ap );
	va_end( ap );
	field( label , value );
	return true;
}
/**
 *  What: implements report_printf() — free-form line to both sinks.
 *  WHY: profile echo, corpus composition and other non-table lines go through the same staging discipline as everything else.
 */
void report_printf( const char *fmt , ... )
{
	if( fmt == NULL )
		return;
	va_list ap;
	va_start( ap , fmt );
	vsnprintf( _r._line , sizeof( _r._line ) , fmt , ap );
	va_end( ap );
	strcat( _r._line , "\n" );
	emit();
}
/**
 *  What: implements report_trace() — stdout + trace file, never the report file.
 *  WHY: the evidence layer must exist (per-measurement numbers for an auditor) without bloating the citable report; one door keeps the separation real.
 */
void report_trace( const char *fmt , ... )
{
	if( fmt == NULL )
		return;
	va_list ap;
	va_start( ap , fmt );
	vsnprintf( _r._line , sizeof( _r._line ) , fmt , ap );
	va_end( ap );
	const size_t len = strlen( _r._line );
	if( len == 0 || _r._line[len - 1] != '\n' )
		strcat( _r._line , "\n" );
	fputs( _r._line , stdout );
	if( _r._trace != NULL )
		fputs( _r._line , _r._trace );
	_r._line[0] = '\0';
}
/**
 *  What: implements report_progress() — the existing " %-31.31s %13s" contract,
 *  plus the optional bar; backspace overwrite; stdout only. WHY: the operator's live view must never corrupt the report or trace files.
 */
void report_progress( const char *label , const char *info , const int done , const int total )
{
	snprintf( _r._line , sizeof( _r._line ) , " %-31.31s %13s " , label ? label : "" , info ? info : "" );
	if( total > 0 )	//	optional 10-char bar: [####......  4/10]
	{
		const int filled = ( done * 10 ) / total;
		char bar[32];
		strcpy( bar , "[" );
		for( int j = 0 ; j < 10 ; j++ )
			strcat( bar , j < filled ? "#" : "." );
		snprintf( bar + strlen( bar ) , sizeof( bar ) - strlen( bar ) , " %2d/%2d]" , done , total );
		strcat( _r._line , bar );
	}
	fputs( _r._line , stdout );	//	stdout ONLY — backspaces would corrupt the report file
	for( size_t j = 0 ; j < strlen( _r._line ) ; j++ )
		putchar( '\b' );
	_r._line[0] = '\0';
}
/**
 *  What: implements report_section() — separator, optional title line, label
 *  width for the following report_columns(). WHY: one call opens a table.
 *  title == NULL skips the title line: the CA layout carries the title inside headers[0] (title + size tag on the header row),
 *  so the caller records the width without printing a line.
 */
void report_section( const char *title , const char *subtitle , const int label_width )
{
	_r._label_width = label_width > 0 ? label_width : 22;
	report_printf( "------" );
	if( title != NULL )
	{
		if( subtitle != NULL && subtitle[0] != '\0' )
			report_printf( " %s %s" , title , subtitle );
		else
			report_printf( " %s" , title );
	}
}
/**
 *  What: implements report_columns() — header row + dash rule, widths stored
 *  for build_row(). WHY: the column geometry is defined once per table; cells then only stage.
 *  NOTE: column 0's width is the label_width recorded by report_section() — its header text does not set it (the CA title+tag header is wider than the label field).
 *  Columns 1..n take their width from their header strings.
 */
void report_columns( const char *const *headers , const int count )
{
	if( headers == NULL || count <= 0 || count > REPORT_MAX_COLUMNS )
		return;
	_r._columns = count;
	_r._widths[0] = _r._label_width;
	for( int c = 0 ; c < count ; c++ )
	{
		snprintf( _r._heads[c] , REPORT_CELL_SIZE , "%s" , headers[c] ? headers[c] : "" );
		if( c > 0 )
			_r._widths[c] = (int)strlen( _r._heads[c] );	//	header length defines the column; cells right-align into it
	}
	_r._line[0] = '\0';
	snprintf( _r._line , sizeof( _r._line ) , " %-*s " , _r._widths[0] , _r._heads[0] );
	for( int c = 1 ; c < count ; c++ )
	{
		char cell[REPORT_LINE_SIZE];
		snprintf( cell , sizeof( cell ) , "| %*s " , _r._widths[c] , _r._heads[c] );
		strcat( _r._line , cell );
	}
	strcat( _r._line , "|" );
	emit();
	_r._line[0] = '\0';
	strcat( _r._line , " " );
	for( int j = 0 ; j < _r._widths[0] ; j++ )
		strcat( _r._line , "-" );
	for( int c = 1 ; c < count ; c++ )
	{
		strcat( _r._line , "|" );
		for( int j = 0 ; j < _r._widths[c] + 2 ; j++ )
			strcat( _r._line , "-" );
	}
	strcat( _r._line , "|" );
	emit();
}
/**
 *  What: implements report_cell() — stage one cell into the module's buffer.
 *  WHY: the caller describes WHAT each cell contains; the module owns HOW it is padded and emitted. Out-of-range columns and NULL formats are dropped.
 */
void report_cell( const int col , const char *fmt , ... )
{
	if( col < 0 || col >= REPORT_MAX_COLUMNS || fmt == NULL )
		return;
	va_list ap;
	va_start( ap , fmt );
	vsnprintf( _r._cells[col] , REPORT_CELL_SIZE , fmt , ap );
	va_end( ap );
}
/**
 *  What: implements report_row() — assemble the staged cells around the
 *  dot-padded label, emit, on both sinks.
 *  WHY: the second-chance "^" marker is appended before the dot padding so a truncated label never cuts it off, and the count feeds the sign-off.
 */
void report_row( const char *label , const bool second_chance )
{
	if( label == NULL || _r._columns == 0 )
		return;
	build_row( label , second_chance );
	emit();
}
/**
 *  What: implements report_minp() — keep the smallest p and name its owner.
 *  WHY: the sign-off's "Min(p)" line must name where the run's most marginal p-value lives; skipping p < 0 keeps invalid rows out of the record.
 */
void report_minp( const double p , const char *cipher , const char *test )
{
	if( p < 0.0 || p >= _r._min_p )
		return;
	_r._min_p = p;
	snprintf( _r._min_p_owner , sizeof( _r._min_p_owner ) , "%s / %s" , cipher ? cipher : "?" , test ? test : "?" );
}
/**
 *  What: implements report_aggregate_row() — failure rate, Wilson 95% CI, the
 *  SP 800-22 §4.2.2 aggregation gate, five staged cells, emit.
 *  WHY: the reportable quantity of §5.9 is computed here, once, and lands in the report directly — no transcription from a trace by hand.
 *  NOTE: expects report_columns() with a six-column aggregate header first.
 */
void report_aggregate_row( const char *cipher , const long evaluated , const long passed )
{
	if( cipher == NULL || evaluated <= 0 || passed < 0 || passed > evaluated )
		return;
	const double p_pass = (double)passed / (double)evaluated;
	const double p_fail = 1.0 - p_pass;
	/**
	 *  NIST aggregation gate: failure rate must sit below 0.01 + 3 sigma (SP 800-22 §4.2.2 aggregation)
	 */
	const double bound = 0.01 + 3.0 * sqrt( 0.01 * 0.99 / (double)evaluated );
	/**
	 *  Wilson 95% interval on the failure proportion, for the report's CI column
	 */
	const double denom = 1.0 + WILSON_Z * WILSON_Z / (double)evaluated;
	const double center = ( p_fail + WILSON_Z * WILSON_Z / ( 2.0 * (double)evaluated ) ) / denom;
	const double half = WILSON_Z * sqrt( p_fail * ( 1.0 - p_fail ) / (double)evaluated + WILSON_Z * WILSON_Z / ( 4.0 * (double)evaluated * (double)evaluated ) ) / denom;
	report_cell( 1 , "%ld" , evaluated );
	report_cell( 2 , "%ld" , passed );
	report_cell( 3 , "%.2f %%" , 100.0 * p_fail );
	report_cell( 4 , "[%.2f , %.2f] %%" , 100.0 * ( center - half ) , 100.0 * ( center + half ) );
	report_cell( 5 , "%s" , p_fail <= bound ? "PASS" : "**FAIL" );
	build_row( cipher , false );
	emit();
}
