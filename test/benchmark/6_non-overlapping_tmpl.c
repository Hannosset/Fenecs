/**
 *  PROJECT Shangri-La Network
 *    @file 6_non-overlapping_tmpl.c
 *   @brief TEST 6 — Non-overlapping Template Matching (m = 2..9, full sweep).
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
#include "non_overlapping_template_tables.h"

/*
 *  Geometry: NIST reference -- N = 8 blocks fixed, M = n/8 computed from the encoded sequence length (replaces the harness M = 1032 convention).
 *  Sweep: all m = 2..9, all 306 non-periodic templates from non_overlapping_template_tables.h (counts verified: 2,4,6,12,20,40,74,148).
 *
 *  Validity guard: for each m the chi2 model requires mu = (M - m + 1) / 2^m >= 5 (per-block count approx. normal).
 *  Rows failing this are SKIPPED with an explicit log line rather than producing garbage p-values.
 *  With the recommended sequence length mu >= 640 even at m = 9, so all eight rows are valid in normal operation.
 *
 *  MAX_EVAL_BITS cap removed: with df = N = 8 fixed, large n only grows mu and does not saturate the chi2 model -- the cap protected the old variable-N geometry and is obsolete here.
 *
 *  Scan: template compared MSB-first (NIST spec, template<m>.dat order); first-bit filter before the full compare, as in the previous harness version.
 *  No skip after match: for non-periodic templates the two variants yield identical counts.
 */
#define	TEMPLATE_MIN_M	2
#define	TEMPLATE_MAX_M	9
#define	NIST_N_BLOCKS	8			/* NIST reference: fixed N = 8 */
 /* One-time table sanity check: counts must match the NIST set. */
static bool tables_verified = false;
static inline bool nist_verify_tables( void )
{
	static const int expect[TEMPLATE_MAX_M + 1] = { 0, 0, 2, 4, 6, 12, 20, 40, 74, 148 };

	for( int m = TEMPLATE_MIN_M ; m <= TEMPLATE_MAX_M ; m++ )
		if( nist_template_count[m] != expect[m] )
		{
			trace_fmt( ", template table count mismatch at m=%d: %d != %d" , m , nist_template_count[m] , expect[m] );
			return false;
		}
	return true;
}

/* Count template matches in one block: positions [start, start+M), * MSB-first comparison. Returns occurrences W. */
static long count_template_block0( const uint8_t *epsilon , size_t start , size_t M , const uint16_t template , const int m )
{
	long W = 0;
	const size_t last = start + M - (size_t)m;

	for( size_t pos = start ; ; pos++ )
	{
		if( pos > last )
			break;
		/* first-bit filter */
		if( ((epsilon[pos] ^ ((template >> (m - 1)) & 1)) & 1) != 0 )
			continue;
		bool match = true;
		for( int j = 1 ; j < m ; j++ )
			if( epsilon[pos + j] != ((template >> (m - 1 - j)) & 1) )
			{
				match = false;
				break;
			}
		if( match )
			W++;
	}
	return W;
}

static long count_template_block( const uint8_t *const epsilon , const size_t start , const size_t M , const uint16_t template , const int m )
{
	uint8_t  tmpl[16];
	uint16_t seen = 0;

	/* precompute template bits once */
	for( int j = 0 ; j < m ; j++ )
		tmpl[j] = (uint8_t)((template >> (m - 1 - j)) & 1);

	long W = 0;
	const uint8_t *p = epsilon + start;
	const uint8_t *end = epsilon + start + M - (size_t)m;

	while( p <= end )
	{
		const void *hit = memchr( p , tmpl[0] , (size_t)(end - p) + 1 );
		if( hit == NULL )
			break;
		p = (const uint8_t *)hit;
		const uint8_t *q = p + 1;
		int j = 1;
		for( ; j < m ; j++ , q++ )
			if( *q != tmpl[j] )
				break;
		if( j == m )
			W++;
		p++;
	}
	(void)seen;
	return W;
}

bool eval_non_overlapping_template( const struct NistTestParams param , const eval_type type )
{
	const struct nist_context *const ctx = nist_init( param , type );

	/* once, at init: the p_min at which the Sidak verdict is already decided */
	const double p_fail = 1.0 - pow( 1.0 - ctx->alpha , 1.0 / (double)NIST_TOTAL_TEMPLATES );  // ~3.28e-5 - the decided-FAIL threshold

	if( !tables_verified )
	{
		if( !nist_verify_tables() )
		{
			nist_free( ctx );
			return false;
		}
		tables_verified = true;
	}

	uint16_t count = 0;
	while( ctx->keepon && count < ctx->num_tests * 40 )
	{
		gen_input( ctx );

		for( int i = 0 ; cipher_names[i] != NULL ; i++ )
		{
			if( rand_encode( i , ctx ) )
			{

				/* NIST geometry: N = 8 fixed, M = n/8 */
				const size_t M = ctx->total_bits / NIST_N_BLOCKS;
				if( M == 0 )
				{
					eval_result( i , -1.0 , ctx );	/* sequence too short */
					continue;
				}

				double p_values[NIST_TOTAL_TEMPLATES];
				for( int j = 0 ; j < sizeof( p_values ) / sizeof( p_values[0] ) ; j++ )
					p_values[j] = 1.0;
				size_t k = 0;					/* evaluable templates */
				double p_min_all = 1.0;		//	minimum over all evaluable templates — this is the verdict input
				int worst_m = 0 , worst_t = 0;

				for( int m = TEMPLATE_MIN_M ; m <= TEMPLATE_MAX_M ; m++ )
				{

					const double mu = ((double)M - (double)m + 1.0) / (double)(1 << m);
					if( mu < 5.0 )					/* chi2 model invalid */
					{
						trace_fmt( ", m=%d, SKIPPED (mu=%.2f < 5)" , m , mu );
						continue;
					}
					const double varWj = (double)M * (1.0 / (double)(1 << m) - (2.0 * m - 1.0) / (double)(1 << (2 * m)));

					int t;		/* hoisted: MSVC OpenMP 2.0 canonical form */
#pragma omp parallel for schedule(static)
					for( t = 0 ; t < nist_template_count[m] ; t++ )
					{
						const uint16_t template = nist_template_table[m][t];
						double chi2 = 0.0;

						for( size_t blk = 0 ; blk < NIST_N_BLOCKS ; blk++ )
						{
							const long W = count_template_block( ctx->epsilon , blk * M , M , template , m );
							const double d = (double)W - mu;
							chi2 += d * d / varWj;
						}

						const double p = nist_igamc( NIST_N_BLOCKS / 2.0 , chi2 / 2.0 );
						p_values[k + t] = p;
					}

					/* serial: row diagnostics from the filled p_values */
					double p_min_m = 1.0;	//	minimum within one m-row — diagnostics only, never gates the verdict
					int worst_t_m = 0;
					for( int t = 0 ; t < nist_template_count[m] ; t++ )
						if( p_values[k + t] < p_min_m )
						{
							p_min_m = p_values[k + t];
							worst_t_m = t;
						}
					trace_fmt( ", m=%d, mu=%.1f, n_tmpl=%d, p_min=%.4g, (tmpl 0x%03X)" , m , mu , nist_template_count[m] , p_min_m , nist_template_table[m][worst_t_m] );

					if( p_min_m < p_min_all )
					{
						p_min_all = p_min_m;
						worst_m = m;
						worst_t = worst_t_m;
					}
					k += nist_template_count[m];
				}

				if( k > 0 )
					eval_arr_result( i , p_values , k , ctx );	/* marginals -> histogram, Sidak -> verdict */
				else
					eval_result( i , -1.0 , ctx );
				count += 1;
			}
		}
	}

	nist_free( (struct nist_context *)ctx );
	return true;
}
