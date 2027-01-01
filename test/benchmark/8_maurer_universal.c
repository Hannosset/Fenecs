/**
 *  PROJECT Shangri-La Network
 *    @file 8_maurer_universal.c
 *   @brief TEST 8 — Maurer's Universal (statistical) Test.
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
 *	What: measures how far apart consecutive occurrences of the same L-bit block fall, on average — in pattern-free bits that average distance grows with the block length in a predictable way.
 *	WHY: score whether the cipher's output is compressible — repeated patterns pull the average distance down.
 *	Statistic: the mean log2 distance between consecutive occurrences of each L-bit block, phi.
 *	P-value: erfc of the normalized deviation of phi from the Marsaglia expected value, with the small-K correction c.
 *	CAVEAT: the test needs at least 387,840 bits (48,480 bytes) — in this battery only the size rungs of 64 KB and above produce measurements.
 */

#define MAURER_MIN_BITS    (387840)	/* 1010 * 2^6 * 6: minimum n for L = 6 */

 /**
  *	What: scores one bit sequence by the spacing of its L-bit blocks, returning the p-value — or the skip marker when the sequence is too short for the block length.
  *	WHY: the eval loop needs one number per sample to judge the cipher's output against.
  *	NOTE: the block length L follows the ladder condition n >= 1010 * 2^L * L — the validity bound of the normal approximation, per the spec.
  */
static double maurer_universal( const uint8_t *const epsilon , const size_t n )
{
	const double	expected_value[17] = { 0, 0, 0, 0, 0, 0, 5.2177052, 6.1962507, 7.1836656,
				8.1764248, 9.1723243, 10.170032, 11.168765,
				12.168070, 13.167693, 14.167488, 15.167379 };
	const double   variance[17] = { 0, 0, 0, 0, 0, 0, 2.954, 3.125, 3.238, 3.311, 3.356, 3.384,
				3.401, 3.410, 3.416, 3.419, 3.421 };

	/**
	 *  THE FOLLOWING REDEFINES L, SHOULD THE CONDITION: n >= 1010*2^L*L NOT BE MET, FOR THE BLOCK LENGTH L.
	 */
	int L = 5;
	if( n >= 387840 )     L = 6;
	if( n >= 904960 )     L = 7;
	if( n >= 2068480 )    L = 8;
	if( n >= 4654080 )    L = 9;
	if( n >= 10342400 )   L = 10;
	if( n >= 22753280 )   L = 11;
	if( n >= 49643520 )   L = 12;
	if( n >= 107560960 )  L = 13;
	if( n >= 231669760 )  L = 14;
	if( n >= 496435200 )  L = 15;
	if( n >= 1059061760 ) L = 16;

	const int Q = 10 * (int)pow( 2 , L );
	const int K = (int)((floor( (double)n / L ) - (double)Q));	 		    /* BLOCKS TO TEST */
	const int p = (int)pow( 2 , L );
	if( (L < 6) || (L > 16) || ((double)K < 5 * pow( 2 , L ))  )
		return -1.0;
	long *T = (long *)calloc( p , sizeof( long ) );
	if( T == NULL )
		return -1.0;

	/* COMPUTE THE EXPECTED:  Formula 16, in Marsaglia's Paper */
	const double c = 0.7 - 0.8 / (double)L + (4 + 32.0 / (double)L) * pow( K , -3.0 / (double)L ) / 15;
	const double sigma = c * sqrt( variance[L] / (double)K );
	const double sqrt2 = sqrt( 2 );
	double sum = 0.0;
	for( int i = 0; i < p; i++ )
		T[i] = 0;
	for( int i = 1; i <= Q; i++ )
	{		
		/* INITIALIZE TABLE */
		long decRep = 0;
		for( int j = 0; j < L; j++ )
			decRep += epsilon[(i - 1) * L + j] * (long)pow( 2 , L - 1 - j );
		T[decRep] = i;
	}
	for( int i = Q + 1; i <= Q + K; i++ )
	{ 	
		/* PROCESS BLOCKS */
		long decRep = 0;
		for( int j = 0; j < L; j++ )
			decRep += epsilon[(i - 1) * L + j] * (long)pow( 2 , L - 1 - j );
		sum += log( i - T[decRep] ) / log( 2 );
		T[decRep] = i;
	}
	const double phi = (double)(sum / (double)K);
	const double arg = fabs( phi - expected_value[L] ) / (sqrt2 * sigma);
	const double p_value = nist_erfc( arg );

	trace_fmt( "phi=%.4f, sigma=%.4f" , phi , sigma );
	free( T );

	return p_value;
}

/**
 *	What: runs the Maurer universal test on every cipher's sample, one after another — only at the size rungs the test can handle.
 *	WHY: maintain the battery loop — every test in this battery follows the same round.
 *	CAVEAT: if the buffers are too small for the test, the suite fails outright instead of skipping — the whole battery verdict goes false.
 */
bool eval_maurer_universal( const struct NistTestParams param , const eval_type type )
{
	const struct nist_context *const ctx = nist_init( param , type );

	if( ctx->num_bytes * 8 < MAURER_MIN_BITS )	/* = 48,480 bytes */
	{
		nist_free( ctx );
		return false;
	}

	uint16_t count = 0;
	while( ctx->keepon && count < ctx->num_tests * 40 )
	{
		gen_input( ctx );

		if( ctx->num_bytes * 8 >= MAURER_MIN_BITS )
		{
			for( int i = 0 ; cipher_names[i] != NULL ; i++ )
			{
				if( rand_encode( i , ctx ) )
				{
					const double p_value = maurer_universal( ctx->epsilon , ctx->total_bits );

					eval_result( i , p_value , ctx );
					count += 1;
				}
			}
		}
		else
			count += 1;
	}
	const bool ans = nist_free( ctx );

	return ans;
}