/**
 *  PROJECT Shangri-La Network
 *    @file 15_dft.c
 *   @brief TEST 15 — Discrete Fourier Transform (spectral)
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
 *	What: turns the sequence into its frequency spectrum and checks that the share of peaks below the threshold matches what pattern-free bits produce.
 *	WHY: score whether the cipher's output carries periodic features — a repeating pattern concentrates spectral energy and shows here.
 *	Statistic: the count of spectral peaks below T = sqrt(3n), against the Rayleigh expectation of the half-spectrum.
 *		the spec's rounded 0.95 understates the expectation by ~60 counts at n = 2^19 — a +0.76 systematic shift in d, measured +0.731 over 810 samples — so the exact Rayleigh value 1 - e^-3 is used for the expected count.
 *	P-value: erfc of the normalized deviation from the expected peak count.
 *	CAVEAT: the transform runs on the largest power of two not exceeding the sequence — the remainder bits are dropped, per the spec.
 *	CAVEAT: this test reads the packed ciphertext buffer (ctx->enc_text) and unpacks bits itself — unlike tests 1, 2, 4, 6, 11 and 13, which read the pre-unpacked ctx->epsilon buffer.
 */

/* P(|X_k| < T) for Rayleigh |X_k| with E|X_k|^2 = n, T^2/n = 3. 
   The spec's rounded 0.95 understates N0 by ~60 counts at n = 2^19, a +0.76 systematic shift in d (measured +0.731 over 810 samples). 
 */
#define DFT_BIN_PASS   (1.0 - exp( -3.0 ))

   /**
	*	What: transforms one real/imaginary array pair in place — the radix-2 spectrum of the input.
	*	WHY: the spectral test measures the sequence through this transform.
	*	NOTE: the length must be a power of two; the work grows with length times its logarithm.
	*/
static void fft_radix2( double *const re , double *const im , const size_t n )
{
	double tr , ti;

	/* --- Bit-reversal permutation --- */
	int j = 0;
	for( size_t i = 1; i < n; i++ )
	{
		size_t bit = n >> 1;
		for( ; j & bit; bit >>= 1 )
			j ^= bit;
		j ^= bit;
		if( i < j )
		{
			tr = re[i]; re[i] = re[j]; re[j] = tr;
			ti = im[i]; im[i] = im[j]; im[j] = ti;
		}
	}

	double nw_re;
	/* --- Butterfly stages: len = 2, 4, 8, ..., n --- */
	for( size_t len = 2; len <= n; len <<= 1 )
	{
		const size_t half = len >> 1;

		/* twiddle base = exp(-2*pi*i / len) */
		const double wlen_re = cos( -2.0 * M_PI / (double)len );
		const double wlen_im = sin( -2.0 * M_PI / (double)len );

		for( size_t i = 0; i < n; i += len )
		{
			double w_re = 1.0;
			double w_im = 0.0;
			for( int k = 0; k < half; k++ )
			{
				const double u_re = re[i + k];
				const double u_im = im[i + k];

				const double v_re = re[i + k + half] * w_re - im[i + k + half] * w_im;
				const double v_im = re[i + k + half] * w_im + im[i + k + half] * w_re;

				re[i + k] = u_re + v_re;
				im[i + k] = u_im + v_im;
				re[i + k + half] = u_re - v_re;
				im[i + k + half] = u_im - v_im;

				/* rotate twiddle: w *= wlen */
				nw_re = w_re * wlen_re - w_im * wlen_im;
				w_im = w_re * wlen_im + w_im * wlen_re;
				w_re = nw_re;
			}
		}
	}
}

/**
 *	What: scores one bit sequence by its spectrum — the share of peaks below the threshold, returned as a p-value.
 *	WHY: the eval loop needs one number per sample to judge the cipher's output against.
 *	NOTE: the expected count uses the exact Rayleigh value; the deviation's denominator keeps the rounded 0.95 — see the finding list before touching either.
 */
static double dft_spectral( const uint8_t *const bits , size_t const nbits )
{
	int n , N1;

	/* Use largest power of 2 <= nbits */
	n = 1;
	while( n * 2 <= (int)nbits )
		n *= 2;
	const int half = n / 2;

	double *const re = (double *)malloc( n * sizeof( double ) );
	double *const im = (double *)malloc( n * sizeof( double ) );
	if( !re || !im )
	{
		free( re );
		free( im );
		return -1.0;
	}

	/* Step 1: bits -> +/-1 */
	for( int j = 0; j < n; j++ )
	{
		int byte_idx = j >> 3;       /* j / 8 */
		int bit_idx = j & 7;        /* j % 8 */
		int bit_val = (bits[byte_idx] >> (7 - bit_idx)) & 1;  /* MSB first */
		re[j] = 2.0 * (double)bit_val - 1.0;
		im[j] = 0.0;
	}

	/* Step 2: FFT */
	fft_radix2( re , im , n );

	/* Steps 3-5: count peaks below threshold */
	const double T = sqrt( 3.0 * (double)n );
	N1 = 0;
	for( int j = 0; j < half; j++ )
	{
		double mag = sqrt( re[j] * re[j] + im[j] * im[j] );
		if( mag < T )
			N1++;
	}

	/* Steps 6-8: p-value */
	const double N0 = DFT_BIN_PASS * (double)half;
	//	d = ((double)N1 - N0) / sqrt( (double)half * 0.95 * 0.05 );
	const double d = ((double)N1 - N0) / sqrt( (double)nbits * 0.95 * 0.05 / 4.0 );
	const double p_value = nist_erfc( fabs( d ) / sqrt( 2.0 ) );
	trace_fmt( ", n=%d, d=%.6f, peaks=%d, expected=%.0f" , n , d, N1 , N0 );
	
	free( re );
	free( im );
	return p_value;
}
/**
 *	What: runs the spectral test on every cipher's sample, one after another.
 *	WHY: maintain the battery loop — every test in this battery follows the same round.
 */
bool eval_dft( const struct NistTestParams param , const eval_type type )
{
	const struct nist_context *const ctx = nist_init( param , type );

	uint16_t count = 0;
	while( ctx->keepon && count < ctx->num_tests * 40 )
	{
		gen_input( ctx );

		for( int i = 0 ; cipher_names[i] != NULL ; i++ )
		{
			rand_encode( i , ctx );

			const double value = dft_spectral( ctx->enc_text , ctx->total_bits );
			eval_result( i , value , ctx );
		}
	}

	return nist_free( ctx );
}