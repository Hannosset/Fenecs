/**
 *  PROJECT Shangri-La Network
 *    @file 11_random_excursion.c
 *   @brief TEST 11 — Random Excursions.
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
 *	What: walks the sequence as a random walk and, between returns to the starting point, checks that visits to each of the eight nearby states spread as chance predicts.
 *	WHY: score whether the cipher's output lingers in some states more than chance would allow — a bias inside a cycle is local drift the balance tests cannot see.
 *	Statistic: chi-squared over the per-cycle visit counts of each state, binned 0..4 and 5+. P-value: incomplete gamma (igamc) with 5/2 degrees of freedom, one per state (±1 .. ±4); the verdict combines the eight by Sidak.
 *	CAVEAT: a walk with too few cycles is statistically empty — the sample is rejected below J = MAX(0.005*sqrt(n), 500) cycles and the eval loop retries with a fresh input, up to ten attempts per measurement.
 *	CAVEAT: this test consumes ctx->epsilon — one bit per byte, pre-unpacked by the framework.
 *	NOTE: both signs of a state share one probability row — the spec folds ±x into a single distribution.
 */

#define STATE_COUNT 8

/**
 *  NIST reference probabilities for state visits (states: -4, -3, -2, -1, 1, 2, 3, 4) and frequencies (0, 1, 2, 3, 4, 5+)
 */
const double	pi[5][6] = { {0.0000000000, 0.00000000000, 0.00000000000, 0.00000000000, 0.00000000000, 0.0000000000},
					 {0.5000000000, 0.25000000000, 0.12500000000, 0.06250000000, 0.03125000000, 0.0312500000},
					 {0.7500000000, 0.06250000000, 0.04687500000, 0.03515625000, 0.02636718750, 0.0791015625},
					 {0.8333333333, 0.02777777778, 0.02314814815, 0.01929012346, 0.01607510288, 0.0803755143},
					 {0.8750000000, 0.01562500000, 0.01367187500, 0.01196289063, 0.01046752930, 0.0732727051} };
/**
 *	What: scores one bit sequence's walk — returns the number of cycles and fills one p-value per state, zeroed when the walk has too few cycles.
 *	WHY: the eval loop needs the per-state p-values to judge the cipher's output, and the cycle count to know whether the sample is valid at all.
 */
int random_excursions( const unsigned char *bits , int n , double *p_values , double *const chi2 )
{
	const size_t constraint = (size_t)MAX( 0.005 * pow( n , 0.5 ) , 500 );
	for( int i = 0 ; i < STATE_COUNT ; i++ )
		p_values[i] = 0.0;

	int *const S_k = (int *)calloc( n , sizeof( int ) );
	int *const cycle = (int *)calloc( MAX( 1000 , n / 100 ) + 1 , sizeof( int ) );
	int J = 0;

	if( S_k != NULL && cycle != NULL )
	{
		S_k[0] = 2 * (int)bits[0] - 1;
		for( int i = 1; i < n; i++ )
		{
			S_k[i] = S_k[i - 1] + 2 * bits[i] - 1;
			if( S_k[i] == 0 )
			{
				J++;
				if( J > MAX( 1000 , n / 100 ) )
				{
					trace_fmt( "ERROR IN FUNCTION randomExcursions:  EXCEEDING THE MAX NUMBER OF CYCLES EXPECTED %d\n." , J );
					free( S_k );
					free( cycle );
					return 0;
				}
				cycle[J] = i;
			}
		}
		if( S_k[n - 1] != 0 )
			J++;
		cycle[J] = n;
	}

	/**
	 *  Valid runs only: J must reach the constraint, otherwise the sample is statistically invalid and the caller must deal a new one.
	 */
	if( J >= constraint )
	{
		// Frequency of state visits per cycle, binned 0..4 and 5+
		double nu[6][8];
		for( int k = 0; k < 6; k++ )
			for( int i = 0; i < STATE_COUNT; i++ )
				nu[k][i] = 0.0;

		int cycleStart = 0;
		int cycleStop = cycle[1];
		for( int j = 1; j <= J; j++ )
		{
			/**
			 *  Allocate space to store frequencies of visits per cycle counter[state_index][visit_count] (visit counts categorized 0, 1, 2, 3, 4, 5+)
			 */
			int counter[STATE_COUNT] = { 0 };

			/* FOR EACH CYCLE */
			for( int i = 0; i < STATE_COUNT; i++ )
				counter[i] = 0;
			for( int i = cycleStart; i < cycleStop; i++ )
			{
				if( (S_k[i] >= 1 && S_k[i] <= 4) || (S_k[i] >= -4 && S_k[i] <= -1) )
				{
					const int b = (S_k[i] < 0 ? 4 : 3);
					counter[S_k[i] + b]++;
				}
			}
			cycleStart = cycle[j] + 1;
			if( j < J )
				cycleStop = cycle[j + 1];

			for( int i = 0; i < STATE_COUNT; i++ )
			{
				if( (counter[i] >= 0) && (counter[i] <= 4) )
					nu[counter[i]][i]++;
				else if( counter[i] >= 5 )
					nu[5][i]++;
			}
		}

		const int stateX[8] = { -4, -3, -2, -1, 1, 2, 3, 4 };
		for( int i = 0; i < 8; i++ )
		{
			const int x = stateX[i];
			double sum = 0.;
			for( int k = 0; k < 6; k++ )
				sum += pow( nu[k][i] - J * pi[(int)fabs( x )][k] , 2 ) / (J * pi[(int)fabs( x )][k]);
			p_values[i] = nist_igamc( 2.5 , sum / 2.0 );
			//	trace_fmt( ",chi2=%.4f" , sum );
			*chi2 = sum;
		}
	}
	free( S_k );
	free( cycle );

	return J;
}

/**
 *	What: runs the random-excursion test on every cipher's sample, retrying invalid samples up to ten times before recording a skip.
 *	WHY: maintain the battery loop — every test in this battery follows the same round.
 */
bool eval_random_excursions( const struct NistTestParams param , const eval_type type )
{
	const struct nist_context *const ctx = nist_init( param , type );

	/**
	 *  ctx->epsilon already holds the bit sequence (one 0/1 byte per bit), filled by encode() on every pass - no separate conversion _buffer needed.
	 */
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
					if( rand_encode( i , ctx ) )
					{
						const size_t constraint = (size_t)MAX( 0.005 * sqrt( (double)ctx->total_bits ) , 500 );

						double p_values[STATE_COUNT];
						double chi2 = 0.0;
						const int J = random_excursions( ctx->epsilon , (int)ctx->total_bits , p_values , &chi2 );
						if( J >= (int)constraint )
						{
							trace_suppress( (cipher_types[i] >= 0x100) && (cipher_types[i] != CHACHA20) );
							if( i == 0 )
								trace_fmt( " %s " , cipher_names[i] );
							else
								trace_fmt( "\n        %s " , cipher_names[i] );
							trace_fmt( ",chi2=%.4f" , chi2 );
							eval_arr_result( i , p_values , STATE_COUNT , ctx );
							accepted = attempt;
							trace_suppress( true );
							break;
						}
						else
						{
							trace_suppress( false );
							trace_fmt( "\n        %s , J=%d < %d cycles -> SKIP (attempt %d/10)\n" , cipher_names[i] , J , (int)constraint , attempt + 1 );
							trace_suppress( true );
						}						
						count += 1;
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
				eval_result( i , -1.0 , ctx );		/* constraint unmet in 10 tries: skip, logged */
		}
		trace_suppress( false );
	}
	return nist_free( ctx );
}