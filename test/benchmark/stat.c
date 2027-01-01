/**
 *  PROJECT Shangri-La Network
 *    @file stat.c
 *   @brief basic statistical functionalities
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
#include <math.h>
#include <stdlib.h>
#include <string.h>

/*---------------------------------------------------------------------		MEAN / STD DEV	*/

/**
 * @brief Arithmetic mean of n double values.
 * @return mean, or 0.0 if n == 0.
 */
double stats_mean( const double *data , size_t n )
{
	if( n == 0 ) return 0.0;

	double sum = 0.0;
	for( size_t i = 0 ; i < n ; i++ ) sum += data[i];
	return sum / (double)n;
}

/**
 * @brief Standard deviation of n double values.
 *
 *  Two-pass algorithm: numerically stable, no compensation for huge sums needed at harness sample counts.
 *  Returns the SAMPLE standard deviation (divide by n-1, the unbiased estimator) ? what you want when comparing a measured distribution against an expected one, 
 *	e.g. the 4-sigma thresholds of the 65,025-pair linear sweep.
 *
 *  @param data  array of n values @param n     element count (must be >= 2 for sample stdev) @param ddof  0 => population stdev (? n),
 *  1 => sample stdev (? n-1) @return stdev, or 0.0 if n < 2 (sample) / n < 1 (population)
 */
double stats_stddev( const double *data , size_t n , int ddof )
{
	if( n == 0 || (ddof == 1 && n < 2) ) return 0.0;

	double mean = stats_mean( data , n );
	double acc = 0.0;

	for( size_t i = 0 ; i < n ; i++ )
	{
		double d = data[i] - mean;
		acc += d * d;
	}

	double denom = (ddof == 1) ? (double)(n - 1) : (double)n;
	return sqrt( acc / denom );
}

/*---------------------------------------------------------------------		MEDIAN	*/

/**
 * @brief Comparison function for qsort — ascending doubles.
 */
static int _cmp_double( const void *a , const void *b )
{
	double x = *(const double *)a;
	double y = *(const double *)b;
	if( x < y ) return -1;
	if( x > y ) return  1;
	return 0;
}

/**
 * @brief Median of n double values (Does not modify the input array).
 *
 *  For odd n: the middle element. For even n: the mean of the two middle elements (the conventional definition, matching numpy.median).
 *  Sorts an internal copy ? O(n log n), one allocation.
 *
 *  @return median, or 0.0 if n == 0. Caller checks for allocation failure via return of NaN? No ? returns 0.0; check errno/NULL input.
 */
double stats_median( const double *data , size_t n )
{
	if( n == 0 ) return 0.0;

	double *tmp = (double *)malloc( n * sizeof( double ) );
	if( tmp == NULL ) return 0.0;		// allocation failure — caller may prefer an abort

	memcpy( tmp , data , n * sizeof( double ) );
	qsort( tmp , n , sizeof( double ) , _cmp_double );

	double median;
	if( n & 1 )
		median = tmp[n / 2];
	else
		median = 0.5 * (tmp[n / 2 - 1] + tmp[n / 2]);

	free( tmp );
	return median;
}

/**
 *  @brief In-place median variant when the caller's _buffer is expendable (e.g. a scratch copy from the TVLA ring _buffer).
 *  No allocation, destroys the ordering of *data.
 */
double stats_median_inplace( double *data , size_t n )
{
	if( n == 0 ) return 0.0;

	qsort( data , n , sizeof( double ) , _cmp_double );

	if( n & 1 ) return data[n / 2];
	return 0.5 * (data[n / 2 - 1] + data[n / 2]);
}
