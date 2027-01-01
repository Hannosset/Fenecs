/**
 *  PROJECT Shangri-La Network
 *    @file 10_cumulative_sums.c
 *   @brief TEST 10 — Cumulative Sums (forward and backward).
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
 *	What: walks the sequence as a plus-one/minus-one walk and checks that its largest excursion stays within what a fair walk produces — once in each direction.
 *	WHY: score whether the cipher's output drifts — an imbalance that builds up along the sequence shows here even when the total balance looks fine.
 *	Statistic: the largest absolute running sum, normalized by sqrt(n); the exact two-series integral turns it into the p-value.
 *	CAVEAT: this test reads the packed ciphertext buffer (ctx->enc_text) and unpacks bits itself — unlike tests 1, 2, 4 and 6, which read the pre-unpacked ctx->epsilon buffer.
 */

static inline double normal_cdf_local( const double x )
{
	return normal_cdf( x );
}

/**
 *	What: converts the largest-excursion measure into the p-value the eval loop judges — the chance a fair walk of this length reaches an excursion this big.
 *	WHY: the eval loop needs one number per sample to judge the cipher's output against.
 *	NOTE: the series is truncated to |k| <= kk — an exact floating-point equivalence, not an approximation:
 *		every interval outside (-9, 9) contributes exactly zero in double precision, so restoring the "full" bounds would only slow the test down without changing one bit of the result.
 */
static double cumulative_sums_p_value( const double z )
{
	if( z < 1e-10 )
		return 1.0;                 /* degenerate: no drift at all */

	/*  Truncation of the series: Phi(x) equals 1.0 in double precision for x >~ 8.3 (1 - Phi(9) ~ 2e-18, below 2^-53), 
	 *	so every interval of the two series that lies entirely outside (-X, X) contributes exactly 0 - 0 or 1 - 1 in the original computation. 
	 *	Restricting k to |k| <= kk is therefore not an approximation but an exact floating-point equivalence; the widest interval of either series is 2z, so kk is padded by one interval on each side. 
	 */
	const double X = 9.0;                          /* 1 - Phi(9) ~ 2e-18 < 2^-53 */
	const long  kk = (long)((X / z) / 4.0) + 2;    /* replaces the +-n/z bounds */

	double sum1 = 0.0 , sum2 = 0.0;

	for( long k = -kk; k <= kk; k++ )
		sum1 += normal_cdf_local( (4.0 * (double)k + 1.0) * z ) - normal_cdf_local( (4.0 * (double)k - 1.0) * z );

	for( long k = -kk; k <= kk; k++ )
		sum2 += normal_cdf_local( (4.0 * (double)k + 3.0) * z ) - normal_cdf_local( (4.0 * (double)k + 1.0) * z );

	double p = 1.0 - sum1 + sum2;

	if( p < 0.0 ) p = 0.0;
	if( p > 1.0 ) p = 1.0;

	return p;
}
/**
 *	What: scores one direction of one bit sequence's walk, returning its p-value — or the skip marker below 100 bits.
 *	WHY: the eval loop needs one number per direction to combine into the sample's verdict.
 */
static double cumulative_sums_one_sequence( const uint8_t *const bits , const size_t n_bits , const int reverse )
{
	if( n_bits < 100 )
		return -1.0;

	double running = 0.0 , max_abs = 0.0;

	for( size_t i = 0; i < n_bits; i++ )
	{
		const size_t idx = reverse ? (n_bits - 1 - i) : i;
		running += get_bit( bits , idx ) ? 1.0 : -1.0;

		if( fabs( running ) > max_abs )
			max_abs = fabs( running );
	}

	const double z = max_abs / sqrt( (double)n_bits );
	const double p_value = cumulative_sums_p_value( z  );
	return p_value;
}

/**
 *	What: runs the cumulative-sums test on every cipher's sample in both directions, verdict by Sidak over the pair.
 *	WHY: maintain the battery loop — every test in this battery follows the same round.
 *	NOTE: both directions walk the same sequence — backward is free power, not a second sample, hence the two-term Sidak.
 */
bool eval_cumulative_sums( const struct NistTestParams param , const eval_type type )
{
	const struct nist_context *const ctx = nist_init( param , type );

	uint16_t count = 0;
	while( ctx->keepon && count < ctx->num_tests * 40 )
	{
		gen_input( ctx );

		for( int i = 0 ; cipher_names[i] != NULL ; i++ )
		{
			if( rand_encode( i , ctx ) )
			{
				/* Whole sequence, both directions, Sidak over the pair -- restores the 1% per-sample rate and restores the test's actual power: drift over 524288 bits instead of 20968. */
				const double p_fwd = cumulative_sums_one_sequence( ctx->enc_text , ctx->total_bits , 0 );
				const double p_bwd = cumulative_sums_one_sequence( ctx->enc_text , ctx->total_bits , 1 );
				trace_fmt( ", P_fwd=%.6f, P_bwd=%.6f" , p_fwd , p_bwd );

				double p_vals[2] = { p_fwd , p_bwd };
				eval_arr_result( i , p_vals , 2 , ctx );
			}
		}
	}
	return nist_free( ctx );
}