/**
 *  PROJECT Shangri-La Network
 *    @file nist_math.c
 *   @brief NIST MARH IMPLEMENTATION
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

double nist_erf( double x )
{
	// constants
	double t , y;
	double a1 = 0.254829592;
	double a2 = -0.284496736;
	double a3 = 1.421413741;
	double a4 = -1.453152027;
	double a5 = 1.061405429;
	double p = 0.3275911;
	// Save the sign of x     
	int sign = 1;
	if( x < 0 )
		sign = -1;
	x = fabs( x );
	// A&S formula 7.1.26     

	t = 1.0 / (1.0 + p * x);
	y = 1.0 - (((((a5 * t + a4) * t) + a3) * t + a2) * t + a1) * t * exp( -x * x );
	return sign * y;
}

double nist_erfc( double x )
{
	double t , z , ans;
	z = fabs( x );
	t = 1.0 / (1.0 + 0.5 * z);

	ans = t * exp( -z * z - 1.26551223 + t * (1.00002368 + t * (0.37409196 + t * (0.09678418 +
		t * (-0.18628806 + t * (0.27886807 + t * (-1.13520398 + t * (1.48851587 +
			t * (-0.82215223 + t * 0.17087277)))))))) );

	return x >= 0.0 ? ans : 2.0 - ans;
}

static const double	rel_error = 1E-12;

const double MACHEP = 1.11022302462515654042E-16;		// 2**-53
const double MAXLOG = 7.09782712893383996732224E2;	// log(MAXNUM)
const double MAXNUM = 1.7976931348623158E308;			// 2**1024*(1-MACHEP)
const double PI = 3.14159265358979323846;			// pi, duh!

const double big = 4.503599627370496e15;
const double biginv = 2.22044604925031308085e-16;

static int sgngam = 0;

double nist_igamc( double a , double x )
{
	double ans , ax , c , yc , r , t , y , z;
	double pk , pkm1 , pkm2 , qk , qkm1 , qkm2;

	if( (x <= 0) || (a <= 0) )
		return(1.0);

	if( (x < 1.0) || (x < a) )
		return(1.e0 - nist_igam( a , x ));

	ax = a * log( x ) - x - nist_lgam( a );

	if( ax < -MAXLOG )
	{
		trace_fmt( ", igamc: UNDERFLOW ax = %f < -MAXLOG (%f)" , ax , -MAXLOG );
		return 0.0;
	}
	ax = exp( ax );

	/* continued fraction */
	y = 1.0 - a;
	z = x + y + 1.0;
	c = 0.0;
	pkm2 = 1.0;
	qkm2 = x;
	pkm1 = x + 1.0;
	qkm1 = z * x;
	ans = pkm1 / qkm1;

	do
	{
		c += 1.0;
		y += 1.0;
		z += 2.0;
		yc = y * c;
		pk = pkm1 * z - pkm2 * yc;
		qk = qkm1 * z - qkm2 * yc;
		if( qk != 0 )
		{
			r = pk / qk;
			t = fabs( (ans - r) / r );
			ans = r;
		}
		else
			t = 1.0;
		pkm2 = pkm1;
		pkm1 = pk;
		qkm2 = qkm1;
		qkm1 = qk;
		if( fabs( pk ) > big )
		{
			pkm2 *= biginv;
			pkm1 *= biginv;
			qkm2 *= biginv;
			qkm1 *= biginv;
		}
	} while( t > MACHEP );

	return ans * ax;
}

double nist_igam( double a , double x )
{
	double ans , ax , c , r;

	if( (x <= 0) || (a <= 0) )
		return 0.0;

	if( (x > 1.0) && (x > a) )
		return 1.e0 - nist_igamc( a , x );

	/* Compute  x**a * exp(-x) / gamma(a)  */
	ax = a * log( x ) - x - nist_lgam( a );
	if( ax < -MAXLOG )
	{
		trace_fmt( ", igamc: UNDERFLOW ax = %f < -MAXLOG (%f)" , ax , -MAXLOG );
		return 0.0;
	}
	ax = exp( ax );

	/* power series */
	r = a;
	c = 1.0;
	ans = 1.0;

	do
	{
		r += 1.0;
		c *= x / r;
		ans += c;
	} while( c / ans > MACHEP );

	return ans * ax / a;
}


/* A[]: Stirling's formula expansion of log gamma
 * B[], C[]: log gamma function between 2 and 3
 */
static unsigned short A[] = {
	0x6661,0x2733,0x9850,0x3f4a,
	0xe943,0xb580,0x7fbd,0xbf43,
	0x5ebb,0x20dc,0x019f,0x3f4a,
	0xa5a1,0x16b0,0xc16c,0xbf66,
	0x554b,0x5555,0x5555,0x3fb5
};
static unsigned short B[] = {
	0x6761,0x8ff3,0x8901,0xc095,
	0xb93e,0x355b,0xf234,0xc0e2,
	0x89e5,0xf890,0x3d73,0xc114,
	0xdb51,0xf994,0xbc82,0xc131,
	0xf20b,0x0219,0x4589,0xc13a,
	0x055e,0x5418,0x0c67,0xc12a
};
static unsigned short C[] = {
	/*0x0000,0x0000,0x0000,0x3ff0,*/
	0x12b2,0x1cf3,0xfd0d,0xc075,
	0xd757,0x7b89,0xaa0d,0xc0d0,
	0x4c9b,0xb974,0xeb84,0xc10a,
	0x0043,0x7195,0x6286,0xc131,
	0xf34c,0x892f,0x5255,0xc143,
	0xe14a,0x6a11,0xce4b,0xc13e
};

#define MAXLGM 2.556348e305


	/* Logarithm of gamma function */
double nist_lgam( double x )
{
	double	p , q , u , w , z;
	int		i;

	sgngam = 1;

	if( x < -34.0 )
	{
		q = -x;
		w = nist_lgam( q ); /* note this modifies sgngam! */
		p = floor( q );
		if( p == q )
		{
		lgsing:
			goto loverf;
		}
		i = (int)p;
		if( (i & 1) == 0 )
			sgngam = -1;
		else
			sgngam = 1;
		z = q - p;
		if( z > 0.5 )
		{
			p += 1.0;
			z = p - q;
		}
		z = q * sin( PI * z );
		if( z == 0.0 )
			goto lgsing;
		/*      z = log(PI) - log( z ) - w;*/
		z = log( PI ) - log( z ) - w;
		return z;
	}

	if( x < 13.0 )
	{
		z = 1.0;
		p = 0.0;
		u = x;
		while( u >= 3.0 )
		{
			p -= 1.0;
			u = x + p;
			z *= u;
		}
		while( u < 2.0 )
		{
			if( u == 0.0 )
				goto lgsing;
			z /= u;
			p += 1.0;
			u = x + p;
		}
		if( z < 0.0 )
		{
			sgngam = -1;
			z = -z;
		}
		else
			sgngam = 1;
		if( u == 2.0 )
			return(log( z ));
		p -= 2.0;
		x = x + p;
		p = x * nist_polevl( x , (double *)B , 5 ) / nist_p1evl( x , (double *)C , 6 );

		return log( z ) + p;
	}

	if( x > MAXLGM )
	{
	loverf:
		printf( "lgam: OVERFLOW\n" );

		return sgngam * MAXNUM;
	}

	q = (x - 0.5) * log( x ) - x + log( sqrt( 2 * PI ) );
	if( x > 1.0e8 )
		return q;

	p = 1.0 / (x * x);
	if( x >= 1000.0 )
		q += ((7.9365079365079365079365e-4 * p
			- 2.7777777777777777777778e-3) * p
			+ 0.0833333333333333333333) / x;
	else
		q += nist_polevl( p , (double *)A , 4 ) / x;

	return q;
}

double nist_polevl( double x , double *coef , int N )
{
	double	ans;
	int		i;
	double *p;

	p = coef;
	ans = *p++;
	i = N;

	do
		ans = ans * x + *p++;
	while( --i );

	return ans;
}

double nist_p1evl( double x , double *coef , int N )
{
	double	ans;
	double *p;
	int		i;

	p = coef;
	ans = x + *p++;
	i = N - 1;

	do
		ans = ans * x + *p++;
	while( --i );

	return ans;
}

double nist_normal( double x )
{
	double arg , result , sqrt2 = 1.414213562373095048801688724209698078569672;

	if( x > 0 )
	{
		arg = x / sqrt2;
		result = 0.5 * (1 + nist_erf( arg ));
	}
	else
	{
		arg = -x / sqrt2;
		result = 0.5 * (1 - nist_erf( arg ));
	}

	return(result);
}
	/**
	 *	Purpose: This function calculates the cumulative distribution function (CDF) for the standard normal distribution (mean = 0, standard deviation = 1).
	 *	Limitations:
	 *	Assumes standard normal distribution (mean = 0, std dev = 1)
	 *	For non-standard normal distributions, additional scaling is required Accuracy depends on the underlying error function implementation
	 */
double normal_cdf( double x )
{
	// Calculate the standard normal CDF using the error function Formula: Phi(x) = 0.5 * (1 + erf(x / sqrt(2)))

	// Constants
	const double SQRT_2 = 1.41421356237309504880;  // sqrt(2)

	// Step 1: Normalize x by dividing by sqrt(2)
	const double normalized_x = x / SQRT_2;

	// Step 2: Compute the error function of the normalized value
	const double erf_value = nist_erf( normalized_x );

	// Step 3: Calculate the CDF using the error function result. The CDF is scaled and shifted to [0,1] range
	return 0.5 * (1.0 + erf_value);
}
