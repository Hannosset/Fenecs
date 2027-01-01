/**
 *  PROJECT Shangri-La Network
 *    @file 12_random_excursion_variant.c
 *   @brief TEST 12 — Random Excursions Variant.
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
 *	What: walks the sequence as a random walk and counts how often each of the eighteen nearby states (±1 .. ±9) is visited over the whole walk — cycles are not split.
 *	WHY: score whether the cipher's output lingers in some states more than chance would allow — the drift measure complementary to test 11.
 *	Statistic: per state, the deviation of the visit count from the cycle count.
 *	P-value: erfc of the normalized deviation, one per visited state; the verdict combines them by Sidak.
 *	CAVEAT: this test reads the packed ciphertext buffer (ctx->enc_text) and unpacks bits itself with get_bit — unlike tests 1, 2, 4, 6, 11 and 13, which read the pre-unpacked ctx->epsilon buffer.
 *	CAVEAT: the sample is rejected below 500 cycles and the eval loop retries with a fresh input, up to ten attempts per measurement.
 */

#define MIN_CYCLES        500
#define NUM_STATES        18
#define HALF              (NUM_STATES / 2)

static const int g_states[NUM_STATES] =
{
	-9, -8, -7, -6, -5, -4, -3, -2, -1,
	 1,  2,  3,  4,  5,  6,  7,  8,  9
};

/* -9 -> 0 , -1 -> 8 , +1 -> 9 , +9 -> 17 */
static inline int state_index( const int S )
{
	return (S < 0) ? (S + HALF) : (S + HALF - 1);
}

/**
 *	What: converts the per-state visit counts into one p-value per visited state — unvisited states are dropped, not scored.
 *	WHY: a state the walk never entered carries no information; scoring it would fake certainty.
 *	NOTE: the returned count is how many p-values were filled — the state-to-slot mapping is not preserved, which the Sidak verdict does not need.
 */
static size_t random_excursion_variant( const size_t nu[NUM_STATES] , const size_t J , double p_values[NUM_STATES] )
{
	size_t n = 0;

	trace_fmt( "xi[%d]={" , NUM_STATES );
	for( int s = 0 ; s < NUM_STATES ; s++ )
	{
		if( nu[s] == 0 )
			continue;	/* state never visited on this walk */

		const double x = (double)(g_states[s] < 0 ? -g_states[s] : g_states[s]);
		const double xi = fabs( (double)nu[s] - (double)J ) / sqrt( 2.0 * (double)J * (4.0 * x - 2.0) );
		p_values[n++] = nist_erfc( xi );
		if( s == 0 )
			trace_fmt( "%.4f" , xi );
		else
			trace_fmt( ", %.4f" , xi );
	}
	trace_fmt( "}" );
	return n;
}

/**
 *	What: walks one sequence once, counts the cycles and the visits to each nearby state — returns the cycle count, 0 when below the minimum.
 *	WHY: the variant test is built from these two numbers — the visits are the measurements, the cycle count is the yardstick.
 */
static size_t get_cumul_visit( const uint8_t *const enc_text , const size_t total_bits , size_t nu[NUM_STATES] )
{
	int S = 0;
	size_t J = 0;
	memset( nu , 0 , NUM_STATES * sizeof nu[0] );

	for( size_t i = 0 ; i < total_bits ; i++ )
	{
		S += get_bit( enc_text , i ) ? 1 : -1;

		if( S == 0 )
		{
			J++;
			continue;
		}

		if( S >= -HALF && S <= HALF )
			nu[state_index( S )]++;
	}
	return J;
}

/**
 *	What: runs the variant test on every cipher's sample, retrying invalid samples up to ten times before recording a skip.
 *	WHY: maintain the battery loop — every test in this battery follows the same round.
 */
bool eval_random_excursion_variant( const struct NistTestParams param , const eval_type type )
{
	const struct nist_context *const ctx = nist_init( param , type );

	uint16_t count = 0;
	while( ctx->keepon && count < ctx->num_tests * 40 )
	{
		gen_input( ctx );

		trace_suppress( true );

		for( int i = 0 ; cipher_names[i] != NULL ; i++ )
		{
			if( ctx->count_eval[i] < ctx->num_tests )
			{
				int accepted = -1;
				for( int attempt = 0 ; attempt < 10 ; attempt++ )
				{
					if(  rand_encode( i , ctx ) )
					{
						/**
						 *  one sequence now yields up to NUM_STATES p-values
						 */
						if( ctx->count_eval[i] < ctx->num_tests )
						{
							size_t nu[NUM_STATES] = { 0 };  // Visit counts for each state
							const size_t J = get_cumul_visit( ctx->enc_text , ctx->total_bits , nu );

							if( J >= MIN_CYCLES )
							{
								trace_suppress( (cipher_types[i] >= 0x100) && (cipher_types[i] != CHACHA20) );

								if( i == 0 )
									trace_fmt( " %s " , cipher_names[i] );
								else
									trace_fmt( "\n        %s " , cipher_names[i] );
								double p_values[NUM_STATES];
								const size_t n = random_excursion_variant( nu , J , p_values );

								eval_arr_result( i , p_values , n , ctx );
								accepted = attempt;
								trace_suppress( true );
								break;
							}
							else
							{
								trace_suppress( false );
								trace_fmt( "\n        %s , J=%d < %d cycles -> SKIP (attempt %d/10)\n" , cipher_names[i] , J , MIN_CYCLES , attempt + 1 );
								trace_suppress( true );
							}
							count += 1;
						}
					}
				}
				if( accepted < 0 )
				{
					trace_suppress( false );
					trace_fmt( "\n        %s , no valid sample in 10 attempts -> SKIP\n" , cipher_names[i] );
					trace_suppress( true );
					eval_result( i , -1.0 , ctx );
				}
			}
			else
				eval_result( i , -1.0 , ctx );
		}
		trace_suppress( false );
	}

	return nist_free( ctx );
}