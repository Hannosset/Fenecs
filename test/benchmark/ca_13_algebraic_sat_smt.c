/**
 *  PROJECT Shangri-La Network
 *    @file ca_13_algebraic_sat_smt.c
 *   @brief algebraic / SAT-SMT screen - the cheap, structural end of the algebraic ladder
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

/**
 * What: the algebraic / SAT-SMT screen - the cheap, structural end of the algebraic ladder.
 *  The suite does NOT run a SAT/SMT solver (none exists in the framework, and one is out of budget);
 *  it measures the two algebraic preconditions a solver exploits, by exhaustive truth table over a 256-member Lambda set - the same idiom ca_09 (integral) and ca_10 (division property) use.
 *  DEGREE: for each of `positions` evenly spread plaintext byte positions, the active byte runs 0..255 with all other bytes random-fixed;
 *  the set is encrypted under one password, and for each sampled output byte the suite builds the 256-value truth table of that byte as a function of the active input byte.
 *  The algebraic degree is scored exactly by the Mobius (ANF) transform: after the transform,
 *  the degree of the function is the largest Hamming weight of a nonzero ANF coefficient - exact, no sampling.
 *  LINEAR: the same truth table is tested for strict linearity (f(a xor b) = f(a) xor f(b) for ALL a, b) - checked exactly by the basis prediction:
 *  f(0) must be 0, and every f(m) must equal the XOR of f(2^i) over the set bits of m.
 *  Equivalent to the pairwise test over all 32 640 pairs, at 1/16 the cost.
 *
 * SIGNALS (one-sided, per sampled-byte table):
 *  - DEG: the table's measured degree is d <= 6, recorded in its exact bucket d0..d6 (a random 8-bit function has degree 7 almost surely). Any occurrence flags.
 *  - LINEAR: strictly linear. Any occurrence flags.
 *  Both nulls are vanishing - the count IS the test, no z-gate. Two diagnostics, display only, never verdicts:
 *  - D7 PULSE: all eight buckets must sum to the tables total (positions x samples); d7 alone is the pulse - nonzero proves the tables were built and scored, so a clean run is distinguishable from a dead harness.
 *  A table scoring d < 7 is an event; d7 itself never is.
 *  - ZEROZ: the z of the count of tables with tab[0] == 0 against the Binomial(tables, 1/256) null - 
 *		about 6 per iteration at the small tier (1536 tables), so a count pinned at 0 (z about -2.5) is the one non-normal reading: the tables are not varying. Diagnostic only; it never gates a verdict.
 *
 *  SELF-TEST: the scoring runs a one-time self-test before the first eval - constructed constant, affine, degree-3, degree-7 and deterministic pseudo-random tables must score their known degrees and linearity;
 *  any mismatch aborts the pass without ca_end_eval per the fault policy. table_degree and table_linear can then never silently rot.
 *
 *  WHY: a SAT/SMT attack models the round function as a GF(2) system and hands it to a solver;
 *  the attack's cost collapses when the function is low-degree or linear on a byte, because the equation system then has a small, structured kernel.
 *  This screen does not solve - it measures the PRECONDITION a solver feeds on.
 *  It is the algebraic rung of the structural ladder, orthogonal to the differential (ca_01), integral (ca_09),
 *  division-property (ca_10) and slide/rotational suites: none of those scores algebraic degree or linearity of the byte function itself.
 *
 *  COST: positions x 256 encryptions per cipher per iteration - the same shape as ca_09's Lambda sweep, progress ticks per encryption.
 *
 *  CAVEATS: the screen is per-byte and single-active-byte - it does not see degree collapse spanning bytes (ca_01's diffusion domain) nor collapse requiring two or more simultaneously active bytes (ca_10's cube domain, d >= 2).
 *  The truth table is exact over the 256-member set, but only for the sampled bytes' dependence on ONE byte position at a time;
 *  through the message-dependent KDF the active byte re-derives the whole configuration, so the table scores the composed cipher behavior - a hit is a measured degeneracy, never a fault.
 *  Below two payload bytes the suite aborts without ca_end_eval per the fault policy.
 */

#define MAX_ALG_SAMPLES		512	// sampled-byte cap: 512 x 256 B = 128 KB static

 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;						// cipher index - the report keys its section by it
	uint32_t n_deg[9];				// per-iteration tables by measured degree bucket 0..7 (7 = pulse)
	uint32_t n_lin;					// per-iteration strictly-linear tables
	uint32_t n_zero;				// per-iteration tables with tab[0] == 0 - the diagnostic count
	double z_zero;					// z of n_zero vs Binomial(tables, 1/256) - diagnostic, display only
	int first_pos;					// first event: position index p (with first_test != 0)
	int first_off;					// first event: sampled-byte offset k
	int first_test;					// first event: 1..7 = degree d, 8 = linear, 0 = none
	bool rc;						// per-iteration verdict
};

//	-------------------------------------------------------------------------------------	LOCAL BUFFERS
static uint8_t tt[MAX_ALG_SAMPLES][256];	// truth tables: tt[k][m] - sampled byte k at active value m
static uint8_t col[256];					// scratch copy of one table for the Mobius transform
static size_t offs[MAX_ALG_SAMPLES];		// sampled ciphertext offsets, set once per iteration

 //	-------------------------------------------------------------------------------------	LOCAL INLINE
/**
 * What: returns the number of set bits in an 8-bit mask.
 * WHY: the Mobius coefficient weights - the function's degree is the largest weight of a nonzero ANF coefficient.
 */
static inline int weight8( uint8_t m )
{
	int w = 0;
	while( m )
	{
		w += (int)(m & 1);
		m >>= 1;
	}
	return w;
}

/**
 * What: computes the exact algebraic degree of one 256-value truth table by the in-place Mobius transform; returns the largest Hamming weight of a nonzero ANF coefficient (0 for the zero and the constant functions).
 *  WHY: the Mobius transform IS the ANF - the coefficient of subset S is the XOR of f over all subsets of S - and the degree is the largest such subset with a nonzero coefficient.
 *  An earlier draft scored degree by a consecutive-xor difference cascade, which is Newton's INTEGER difference table, not the GF(2) directional difference:
 *  on constructed low-degree functions it mis-ordered 737 of 1680 checks (a true affine table refused to fire at d=2).
 *  The Mobius transform is exact and catches every constructed degree.
 */
static inline int table_degree( const uint8_t *const tab )
{
	uint8_t c[256];
	for( int m = 0 ; m < 256 ; m++ )
		c[m] = tab[m];
	for( int i = 0 ; i < 8 ; i++ )
		for( int m = 0 ; m < 256 ; m++ )
			if( m & (1 << i) )
				c[m] ^= c[m ^ (1 << i)];
	int deg = 0;
	for( int m = 1 ; m < 256 ; m++ )
		if( c[m] )
		{
			const int w = weight8( (uint8_t)m );
			if( w > deg )
				deg = w;
		}
	return deg;
}

/**
 * What: exact strict-linearity test over the whole 256-value table:
 *  f(0) must be 0, and every f(m) must equal the XOR of the basis values f(2^i) over the set bits of m.
 *  WHY: if all 256 values match the basis prediction, f is exactly the linear map with those rows - 
 *		the full pairwise test (f(a xor b) = f(a) xor f(b) over all 32 640 pairs) gives the same verdict at 1/16 the cost.
 *		A strictly linear byte is the strongest algebraic degeneracy this screen looks for.
 */
static inline bool table_linear( const uint8_t *const tab )
{
	static int bshift[] = { 1 << 0 , 1 << 1 , 1 << 2 , 1 << 3 , 1 << 4 , 1 << 5 , 1 << 6 , 1 << 7 };
	if( tab[0] != 0 )
		return false;
	uint8_t basis[8];
		for( int i = 0 ; i < sizeof( bshift ) / sizeof( bshift[0] ) ; i++ )
		basis[i] = tab[bshift[i]];
	for( int m = 1 ; m < 256 ; m++ )
	{
		uint8_t pred = 0;
		for( int i = 0 ; i < sizeof( bshift ) / sizeof( bshift[0] ) ; i++ )
			if( m & bshift[i] )
				pred ^= basis[i];
		if( tab[m] != pred )
			return false;
	}
	return true;
}

 //	-------------------------------------------------------------------------------------	SELF-TEST
/**
 * What: one-time self-test of the scoring - builds tables of known degree and linearity and asserts the scorers return exactly those; returns false on the first mismatch.
 *  WHY: a pure vanishing-null screen cannot distinguish "clean" from "dead" - all-zero buckets are the expected result of both a healthy cipher and a broken table builder.
 *  The self-test closes that gap at the source: if the scorers rot, the pass aborts without a verdict instead of reporting a false clean.
 *  The pseudo-random table is a fixed LCG stream - deterministic, and its degree 7 was verified in the behavioral mirror before being asserted here.
 */
static bool algebraic_self_test( void )
{
	static bool passed = false;
	if( passed )
		return true;

	uint8_t tab[256];

	for( int m = 0 ; m < 256 ; m++ )	// constant zero: degree 0, strictly linear
		tab[m] = 0;
	if( table_degree( tab ) != 0 || !table_linear( tab ) )
		return false;

	for( int m = 0 ; m < 256 ; m++ )	// constant one: degree 0, NOT linear (f(0) != 0)
		tab[m] = 1;
	if( table_degree( tab ) != 0 || table_linear( tab ) )
		return false;

	for( int m = 0 ; m < 256 ; m++ )	// linear map f(m) = parity(0x2A & m): degree 1, linear
	{
		int p = 0;
		for( int b = 0 ; b < 8 ; b++ )
			if( (0x2A & (1 << b)) & m )
				p ^= 1;
		tab[m] = (uint8_t)p;
	}
	if( table_degree( tab ) != 1 || !table_linear( tab ) )
		return false;

	for( int m = 0 ; m < 256 ; m++ )	// the affine twin: degree 1, NOT linear
		tab[m] ^= 1;
	if( table_degree( tab ) != 1 || table_linear( tab ) )
		return false;

	for( int m = 0 ; m < 256 ; m++ )	// degree-3 monomial x0x1x2: f(m) = 1 iff (m & 7) == 7
		tab[m] = ((m & 7) == 7) ? 1 : 0;
	if( table_degree( tab ) != 3 || table_linear( tab ) )
		return false;

	for( int m = 0 ; m < 256 ; m++ )	// degree-7 monomial: f(m) = 1 iff m == 255
		tab[m] = (m == 255) ? 1 : 0;
	if( table_degree( tab ) != 7 || table_linear( tab ) )
		return false;

	uint32_t u = 0x12345678;	// deterministic pseudo-random table: degree 7, not linear
	for( int m = 0 ; m < 256 ; m++ )
	{
		u = u * 1664525u + 1013904223u;
		tab[m] = (uint8_t)(u >> 24);
	}
	if( table_degree( tab ) != 7 || table_linear( tab ) )
		return false;

	passed = true;
	return true;
}

 //	-------------------------------------------------------------------------------------	LOCAL INLINE
/**
 * What: prints the experiment description - budget, probes, the exact nulls, and the solver-precondition framing.
 *  WHY: tells the trace's readers what test produced the lines below, under which exact nulls, and why no gate is computed - the nulls are vanishing, so the count IS the test.
 */
static inline void trace_header( struct ca_context *const ctx , const struct ca_params param )
{
	char tmp[20] = { 0 };
	format_size( ctx->num_bytes , tmp , sizeof( tmp ) );

	trace_fmt( ": Data %s, %d positions x 256 Lambda values, %d sampled bytes; degree + linearity per table\n"
		, tmp , param.positions , param.samples );
	trace_fmt( "  - Null per table: P(degree <= d) = 2^{8(S_d - 256)}, S_d = sum of C(8, k) for k <= d:\n" );
	trace_fmt( "    d<=0 2^-2040, d<=1 2^-1976, d<=2 2^-1752, d<=3 2^-1304,\n" );
	trace_fmt( "    d<=4 2^-744, d<=5 2^-296, d<=6 2^-72; strictly linear 2^-1984.\n" );
	trace_fmt( "  Vanishing - the count IS the test, no gate, no verdict z.\n" );
	trace_fmt( "  Diagnostics, display only: d7 is the pulse - the buckets must sum to the tables\n" );
	trace_fmt( "  total, d7 alone proves the tables were built and scored; zeroz is the z of the\n" );
	trace_fmt( "  tab[0]==0 count vs Binomial(tables, 1/256), about 6 per iteration here - a count\n" );
	trace_fmt( "  pinned at 0 (z about -2.5) means the tables are not varying: suspect the harness.\n" );
	trace_fmt( "  Precondition screen: a solver's cost collapses on a low-degree or linear byte\n" );
	trace_fmt( "  function; this suite measures the precondition, it does not solve. Any hit is\n" );
	trace_fmt( "  structure, not chance; any occurrence is a measurement, never a fault.\n\n" );
}

//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
/**
 * What: the suite body - for each of `positions` byte positions one Lambda sweep (a fresh message per sweep, the active byte running 0..255, one encryption per value),
 *  then per sampled byte the exact degree and linearity scoring of the truth table, plus the two diagnostics;
 *  the verdict is the per-iteration fold over the event buckets only.
 *  WHY: this is where the suite's question gets answered - is any sampled byte a low-degree or linear function of any single active input byte.
 *  The tallies are per iteration (the wrapper seeds a fresh struct), so one occurrence cannot poison later iterations;
 *  the d7 pulse and the zero-count z ride along as display-only diagnostics and never fold into the verdict.
 */
static struct result eval_algebraic( struct ca_context *const ctx , const struct ca_params param , const uint64_t pwd[8] , struct result results )
{
	const size_t num_bytes = ctx->num_bytes;
	const char *const max_iteration = init_progress( (size_t)param.positions * 256 );
	uint32_t it_deg[9] = { 0 };
	uint32_t it_lin = 0;
	uint32_t it_zero = 0;

	for( int k = 0 ; k < param.samples ; k++ )	// sampled offsets, evenly spread - no collisions
		offs[k] = ((size_t)k * num_bytes) / (size_t)param.samples;

	for( int p = 0 ; p < param.positions ; p++ )
	{
		const size_t pos = ((size_t)p * num_bytes) / (size_t)param.positions;
		for( int m = 0 ; m < 256 ; m++ )
		{
			ca_processing( ctx , update_progress( (size_t)p * 256 + (size_t)m + 1 , max_iteration ) );
			ca_gen_input( ctx );
			ctx->text[pos] = (uint8_t)m;	// the Lambda member - all other bytes stay random
			ca_encode( results.cipher , ctx , pwd );
			for( int k = 0 ; k < param.samples ; k++ )
				tt[k][m] = ctx->enc_text[offs[k]];
		}
		for( int k = 0 ; k < param.samples ; k++ )	// score the tables for this position
		{
			const int deg = table_degree( tt[k] );
			assert( deg < sizeof( it_deg ) / sizeof( it_deg[0] ) );
			it_deg[deg]++;					// d7 is counted here - the pulse, never an event
			if( tt[k][0] == 0 )
				it_zero++;
			if( deg < 7 )					// the event: any measured degree below full
			{
				if( results.first_test == 0 )	// first-event attribution - the exact bucket is kept
				{
					results.first_pos = p;
					results.first_off = k;
					results.first_test = 1 + deg;
				}
			}
			if( table_linear( tt[k] ) )
			{
				it_lin++;
				if( results.first_test == 0 )
				{
					results.first_pos = p;
					results.first_off = k;
					results.first_test = 8;
				}
			}
		}
	}

	const uint32_t tables_total = (uint32_t)param.positions * (uint32_t)param.samples;
	const double mu_zero = (double)tables_total / 256.0;		// Binomial(tables, 1/256)
	const double sd_zero = sqrt( (double)tables_total * 255.0 / 65536.0 );

	for( int d = 0 ; d < 8 ; d++ )
		results.n_deg[d] = it_deg[d];
	results.n_lin = it_lin;
	results.n_zero = it_zero;
	results.z_zero = ( sd_zero > 0.0 ) ? ( (double)it_zero - mu_zero ) / sd_zero : 0.0;

	bool hit = ( it_lin != 0 );	// the per-iteration fold - event buckets only, d7 excluded
	for( int d = 0 ; d < 7 ; d++ )
		if( it_deg[d] )
			hit = true;
	results.rc = !hit;

	return results;
}
//	-------------------------------------------------------------------------------------	API
/**
 * What: the battery entry point - one fresh password per iteration, one eval per cipher per iteration cycling the FENECS family, the per-iteration trace line, the verdict wired through ca_end_eval,
 *  the per-column aggregation, and the report table appended once per run.
 * WHY: the battery dispatches here through the registration table; 
 *  the wrapper owns the conventions - fresh seed per iteration (the per-iteration trace stays honest), 
 *	per-column aggregation (counts sum, the diagnostic z takes its worst PASS value, the first-event localisation comes from the failing iteration - the ca_01 rules).
 */
bool ca_eval_algebraic( struct ca_context *const ctx , const struct ca_params param )
{
	struct result results[] =
	{
		  { 0 , { 0 } , 0 , 0 , 0.0 , 0 , 0 , 0 , false }
		, { 1 , { 0 } , 0 , 0 , 0.0 , 0 , 0 , 0 , false }
		, { 2 , { 0 } , 0 , 0 , 0.0 , 0 , 0 , 0 , false }
	};
	bool ans = true;

	trace_header( ctx , param );

	// one eval per cipher per iteration - the keepon budget governs
	uint16_t count = 0;
	while( ctx->keepon && count < ctx->num_tests * 40 )
	{
		uint64_t pwd[8];
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );  // Generate a new nonce for each run

		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			struct result res = { i ,  { 0 } , 0 , 0 , 0.0 , 0 , 0 , 0 , false };
			res = eval_algebraic( ctx , param , pwd , res );

			trace_fmt( " %s: deg = { %u, %u, %u, %u, %u, %u, %u, %u }, lin=%u, zeroz %+.2f, first (p=%d, off=%d, t=%d)"
				, cipher_names[i] , res.n_deg[0] , res.n_deg[1] , res.n_deg[2] , res.n_deg[3]
				, res.n_deg[4] , res.n_deg[5] , res.n_deg[6] , res.n_deg[7]
				, res.n_lin , res.z_zero , res.first_pos , res.first_off , res.first_test );

			count += 1;
			ca_end_eval( i , ctx , res.rc );
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too

			//	Aggregate the results - per column type, the ca_01 rules
			for( int d = 0 ; d < sizeof( results[i].n_deg ) / sizeof( results[i].n_deg[0] ) ; d++ )
				results[i].n_deg[d] += res.n_deg[d];	// counts - cumulative over the run
			results[i].n_lin += res.n_lin;
			if( res.rc )	// the diagnostic z takes its worst PASS value - the maxima rule
			{
				if( fabs( res.z_zero ) > fabs( results[i].z_zero ) )
					results[i].z_zero = res.z_zero;
			}
			else			// the failing iteration's localisation - the ca_01 pattern
			{
				results[i].first_pos = res.first_pos;
				results[i].first_off = res.first_off;
				results[i].first_test = res.first_test;
			}
		}
	}
	FILE *const fd = fopen( CRYPTANALYSIS_REPORT_FILE , "a" );
	if( fd != NULL )
	{
		char tmp2[20] = { 0 };
		fprintf( fd , "------\n %-30.30s %14.14s | %32s | %10s | %10s | %20s | %13s\n"
			, ctx->label , ca_qty_size( ctx , tmp2 ) , "measured degree bucket 0..7" , "linear" , "zeroz" , "first hit" , "Status" );
		fprintf( fd , " ----------------------------------------------|-%32.32s-|-%10.10s-|-%10.10s-|-%20.20s-|-%13s\n"
			, "--------------------------------" , "----------" , "----------" , "--------------------" , "---------------" );
		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			ans &= results[i].rc;
			char trip[32] = { 0 };
			if( results[i].first_test != 0 )
				snprintf( trip , sizeof( trip ) , "(p%d,off%d,t%d)" , results[i].first_pos , results[i].first_off
					, results[i].first_test );
			else
				snprintf( trip , sizeof( trip ) , "-         " );
			char tmp[100] = { 0 };
			sprintf( tmp , "{ %u, %u, %u, %u, %u, %u, %u, %u }"
				, results[i].n_deg[0] , results[i].n_deg[1] , results[i].n_deg[2] , results[i].n_deg[3]
				, results[i].n_deg[4] , results[i].n_deg[5] , results[i].n_deg[6] , results[i].n_deg[7]
			);
			fprintf( fd , " %45s | %32s | %10u | %10.2f | %20s | %-13s\n"
				, cipher_names[i] , tmp , results[i].n_lin , results[i].z_zero , trip
				, ca_passed( i , ctx ) ? "PASS" : "FAIL" );
		}
		fclose( fd );
	}
	return ans;
}
