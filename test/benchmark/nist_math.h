/**
 *  PROJECT Shangri-La Network
 *    @file nist_math.h
 *   @brief NIDST mathematical interface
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
#ifndef __NIST_MATH_H_INCLUDED__
#define __NIST_MATH_H_INCLUDED__

#ifndef M_PI
#	define M_PI 3.14159265358979323846
#endif

#ifndef M_SQRT1_2
#define M_SQRT1_2	0.70710678118654752440	// 1/sqrt(2) - MSVC needs _USE_MATH_DEFINES
#endif

#ifdef __cplusplus
extern "C" {
#endif

	double nist_erf( const double );
	double nist_erfc( const double );

	double nist_igamc( double a , double x );
	double nist_igam( double a , double x );
	double nist_lgam( double x );
	double nist_p1evl( double x , double *coef , int N );
	double nist_polevl( double x , double *coef , int N );
	double nist_erf( double x );
	double nist_erfc( double x );
	double nist_normal( double x );
	double normal_cdf( double x );
#ifdef __cplusplus
}
#endif

#endif	//	__NIST_MATH_H_INCLUDED__