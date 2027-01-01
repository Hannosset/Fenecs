/**
 *  PROJECT Shangri-La Network
 *    @file cryptanalysis.c
 *   @brief Cryptanalysis main entry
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

/*-------------------------------------------------------------------------------------	EXTERNAL DECLARATION	*/
bool ca_eval_differential( struct ca_context *const ctx , const struct ca_params param );
bool ca_eval_linear( struct ca_context *const ctx , const struct ca_params param );
bool ca_eval_integral( struct ca_context *const ctx , const struct ca_params param );
bool ca_eval_related_key( struct ca_context *const ctx , const struct ca_params param );
bool ca_eval_impossible_differential( struct ca_context *const ctx , const struct ca_params param );
bool ca_eval_truncated_differential( struct ca_context *const ctx , const struct ca_params param );
bool ca_eval_rectangle( struct ca_context *const ctx , const struct ca_params param );
bool ca_eval_hodiff( struct ca_context *const ctx , const struct ca_params param );
bool ca_eval_mitm( struct ca_context *const ctx , const struct ca_params param );
bool ca_eval_div_prop_cube_attacks( struct ca_context *const ctx , const struct ca_params param );
bool ca_eval_invariant_subspace( struct ca_context *const ctx , const struct ca_params param );
bool ca_eval_slide_rotational( struct ca_context *const ctx , const struct ca_params param );
bool ca_eval_algebraic( struct ca_context *const ctx , const struct ca_params param );
bool ca_eval_mask_recovery( struct ca_context *const ctx , const struct ca_params param );
bool ca_eval_dfa( struct ca_context *const ctx , const struct ca_params param );
bool ca_eval_timing( struct ca_context *const ctx , const struct ca_params param );
bool ca_eval_dpa( struct ca_context *const ctx , const struct ca_params param );
bool ca_eval_tvla( struct ca_context *const ctx , const struct ca_params param );
bool ca_eval_hamming( struct ca_context *const ctx , const struct ca_params param );
bool ca_eval_differential_linear( struct ca_context *const ctx , const struct ca_params param );

/*-------------------------------------------------------------------------------------		LOCAL VARIABLES	*/
static const struct ca_params ca_param_test[] =
{
	{
		.msg_size = 1024
		// Sweep parameters
		, .sweep_bits = 8 , .positions = 4 , .trials = 8 , .samples = 512
	// Higher-order differential parameters
	, .hodiff_trials = { 0 , 128 , 64 , 16 }
	// Meet-in-the-middle parameters
	, .mitm_trials = 128 , .mitm_keys = 64
	// Slide attack parameters
	, .slide_samples = 96 , .slide_bits = 64
	// Differential comparison
	, .diff_bits = 32 , .diff_s = 2048
	// Linear comparison
	, .lin_s = 8192
	// Related-key comparison
	, .key_bits = 32 , .key_s = 1024
	// Side-channel parameters
	, .timing = 3000 , .tvla = 5000 , .hamming = 5000
	// Cube test parameters
	, .cubes = 8 , .keys = 5
	, ._alpha = 0.001
}
, {
	.msg_size = 64 * 1024
	// Sweep parameters
	, .sweep_bits = 8 , .positions = 3 , .trials = 6 , .samples = 512
	// Higher-order differential parameters
	, .hodiff_trials = { 0 , 64 , 32 , 8 }
	// Meet-in-the-middle parameters
	, .mitm_trials = 64 , .mitm_keys = 32
	// Slide attack parameters
	, .slide_samples = 64 , .slide_bits = 32
	// Differential comparison
	, .diff_bits = 32 , .diff_s = 256
	// Linear comparison
	, .lin_s = 1024
	// Related-key comparison
	, .key_bits = 32 , .key_s = 256
	// Side-channel parameters
	, .timing = 600 , .tvla = 1000 , .hamming = 1000
	// Cube test parameters
	, .cubes = 8 , .keys = 5
	, ._alpha = 0.001
}
, {
	.msg_size = 1024 * 1024
	// Sweep parameters
	, .sweep_bits = 4 , .positions = 3 , .trials = 8 , .samples = 128
	// Higher-order differential parameters
	, .hodiff_trials = { 0 , 16 , 8 , 2 }
	// Meet-in-the-middle parameters
	, .mitm_trials = 32 , .mitm_keys = 32
	// Slide attack parameters
	, .slide_samples = 16 , .slide_bits = 8
	// Differential comparison
	, .diff_bits = 256 , .diff_s = 64
	// Linear comparison
	, .lin_s = 256
	// Related-key comparison
	, .key_bits = 32 , .key_s = 64
	// Side-channel parameters
	, .timing = 120 , .tvla = 200 , .hamming = 200
	// Cube test parameters
	, .cubes = 6 , .keys = 3
	, ._alpha = 0.001
}
, {
	.msg_size = 16 * 1024 * 1024
	// Sweep parameters
	, .sweep_bits = 4 , .positions = 3 , .trials = 8 , .samples = 128
	// Higher-order differential parameters
	, .hodiff_trials = { 0 , 16 , 8 , 2 }
	// Meet-in-the-middle parameters
	, .mitm_trials = 16 , .mitm_keys = 16
	// Slide attack parameters
	, .slide_samples = 16 , .slide_bits = 8
	// Differential comparison
	, .diff_bits = 16 , .diff_s = 16
	// Linear comparison
	, .lin_s = 64
	// Related-key comparison
	, .key_bits = 16 , .key_s = 16
	// Side-channel parameters
	, .timing = 32 , .tvla = 48 , .hamming = 48
	// Cube test parameters
	, .cubes = 6 , .keys = 3
	, ._alpha = 0.001
}
, {
	.msg_size = 256 * 1024 * 1024
	// Sweep parameters
	, .sweep_bits = 4 , .positions = 2 , .trials = 8 , .samples = 64
	// Higher-order differential parameters
	, .hodiff_trials = { 0 , 8 , 4 , 1 }
	// Meet-in-the-middle parameters
	, .mitm_trials = 8 , .mitm_keys = 8
	// Slide attack parameters
	, .slide_samples = 8 , .slide_bits = 4
	// Differential comparison
	, .diff_bits = 8 , .diff_s = 4
	// Linear comparison
	, .lin_s = 16
	// Related-key comparison
	, .key_bits = 8 , .key_s = 4
	// Side-channel parameters
	, .timing = 12 , .tvla = 16 , .hamming = 16
	// Cube test parameters
	, .cubes = 4 , .keys = 2
	, ._alpha = 0.001
}
, {
	.msg_size = 512 * 1024 * 1024
	// Sweep parameters
	, .sweep_bits = 4 , .positions = 1 , .trials = 8 , .samples = 32
	// Higher-order differential parameters
	, .hodiff_trials = { 0 , 4 , 2 , 1 }
	// Meet-in-the-middle parameters
	, .mitm_trials = 4 , .mitm_keys = 4
	// Slide attack parameters
	, .slide_samples = 4 , .slide_bits = 4
	// Differential comparison
	, .diff_bits = 4 , .diff_s = 2
	// Linear comparison
	, .lin_s = 8
	// Related-key comparison
	, .key_bits = 4 , .key_s = 4
	// Side-channel parameters
	, .timing = 8 , .tvla = 10 , .hamming = 10
	// Cube test parameters
	, .cubes = 4 , .keys = 2
	, ._alpha = 0.001
}
};

static const struct ca_eval ca_fct_eval[] =
{
	  { "Differential / avalanche" , { 1024 , 4096 , 4096 } , { 1 , 2 , 4 } , ca_eval_differential , "classical" , "input differences propagate to output differences; key bits recovered from biased output-difference distributions" }
	, { "Impossible differential" , { 1024 , 4096 , 4096 } , { 1 , 2 , 4 } , ca_eval_impossible_differential , "classical" , "per-input-bit difference screen: never-equal bytes (impossible output conditions, pooled z) and always-equal bytes (deterministic differentials, any occurrence flags)" }
	, { "Truncated differential" , { 1024 , 4096 , 4096 } , { 1 , 2 , 4 } , ca_eval_truncated_differential , "classical" , "inactive-byte profile over one-bit input differences: per-byte excess z (difference confined away from a byte), pooled z, and budget-calibrated wide-truncation events (difference confined to a byte subset)" }
	, { "Rectangle" , { 1024 , 4096 , 4096 } , { 1 , 4 , 16 } , ca_eval_rectangle , "classical" , "amplified boomerang, non-adaptive: four chosen plaintexts in two pairs sharing the top difference; per-byte equality of the two output differences — excess equality is the truncated rectangle signal. Decryption-free: the Fenecs API enforces integrity (Trivium MAC over ciphertext, plaintext-hash binding), so the adaptive boomerang is unavailable at the API level by design" }
	, { "Linear" , { 1024 , 4096 , 4096 } , { 1 , 4 , 16 } , ca_eval_linear , "classical" , "Matsui: biased linear approximations between plaintext, ciphertext and key bits; known-plaintext attack" }
	, { "higher-order differentials" , { 1024 , 4096 , 4096 } , { 1 , 8 , 32 } , ca_eval_hodiff , "classical" , "integral/sum-of-ciphers: for orders 1-3, XOR of 2^d ciphertexts over a random d-bit cube; excess zero bytes in the accumulator mark surviving algebraic structure. Full-zero accumulator (any occurrence) is the integral signature. Note: 2^d encryptions per trial — order 3 is the suite's cost driver" }
	, { "Related key" , { 1024 , 4096 , 4096 } , { 1 , 2 , 4 } , ca_eval_related_key , "structural" , "single key-bit flips: per-bit avalanche z maps key-schedule leaks; exercises the per-block keying directly" }
	, { "Meet-in-the-middle" , { 1024 , 4096 , 4096 } , { 1 , 4 , 8 } , ca_eval_mitm , "structural" , "double-encryption degeneracy: collapse (E_K1^K2(P) vs E_K2(E_K1(P)), full match = group-like structure) and key collision (re-encryption of the middle under wrong keys; full match = equivalent keys). Meet statistic pending decrypt" }
	, { "Integral" , { 1024 , 4096 , 4096 } , { 1 , 4 , 16 } , ca_eval_integral , "structural" , "multiset/square attack: sums over a structured plaintext set collapse to constants in some bytes; detects incomplete diffusion" }
	, { "Division prop / cube attacks" , { 1024 , 4096 , 4096 } , { 1 , 8 , 32 } , ca_eval_div_prop_cube_attacks , "structural" , "cube/degree screen: d=3 cubes x random keys, 8 encryptions each; excess zero sums (division property), affine/constant/key-invariant superpolys and the integral signature flag." }
	, { "Invariant subspace" , { 1024 , 4096 , 4096 } , { 1 , 8 , 32 } , ca_eval_invariant_subspace , "structural" , "invariant subspace: subspaces or patterns preserved through all rounds; cheap structural check, not an attack itself" }
	, { "Slide and rotational" , { 1024 , 4096 , 4096 } , { 1 , 8 , 32 } , ca_eval_slide_rotational , "structural" , "self-similarity of rounds; per-block keying in FENECS breaks slide structure (verify the key schedule differs per block beyond an IV)" }
	, { "Algebraic / SAT-SMT" , { 1024 , 4096 , 4096 } , { 1 , 8 , 32 } , ca_eval_algebraic , "structural" , "exact degree + linearity per sampled byte over the Lambda set" }
	, { "Mask recovery" , { 1024 , 4096 , 4096 } , { 1 , 8 , 32 } , ca_eval_mask_recovery , "structural" , "the mask-recovery experiment the FENECS draft names as the binding check that converts the permutation layer's hiding effect from a model into a measured boundary." }
	, { "Diff. fault analysis (DFA)" , { 1024 , 1024 , 1024 } , { 1 , 4 , 16 } , ca_eval_dfa , "side-channel" , "fault-injection sibling of differential: compares correct and corrupted encryptions to recover the last-round key" }
	, { "Timing" , { 1024 , 4096 , 4096 } , { 1 , 4 , 16 } , ca_eval_timing , "side-channel" , "wall-clock dependence on secret-dependent branches and table lookups" }
	, { "DPA / CPA" , { 1024 , 4096 , 4096 } , { 1 , 4 , 8 } , ca_eval_dpa , "side-channel" , "differential/correlation power analysis: the exploitation side; TVLA is the screening test, CPA uses the leakage model" }
	, { "TVLA" , { 1024 , 4096 , 4096 } , { 1 , 2 , 4 } , ca_eval_tvla , "leakage model" , "leakage assessment, not an attack: Welch t-test over power traces certifies leakage presence, not key recovery" }
	, { "Hamming" , { 1024 , 4096 , 4096 } , { 1 , 2 , 8 } , ca_eval_hamming , "leakage model" , "Hamming weight (register content) or Hamming distance (state transition); the physical model behind DPA/CPA" }
	, { "Differential-linear" , { 1024 , 4096 , 4096 } , { 1 , 4 , 16 } , ca_eval_differential_linear , "classical" , "Langford-Hellman composite: fixed input difference propagates through the first rounds; linear correlation of the output-difference distribution measured at the ciphertext. Tests the differential-to-linear linkage the individual suites cannot reach"
}

};

/*-------------------------------------------------------------------------------------	LOCAL INLINES	*/
static inline void ca_headers( const char *name )
{
	static bool nistheader = false;
	if( !nistheader )
	{
		printf( "\n--------------\n\n %-30.30s %14.14s " , name , "(#  - Size)" );
		printf( "| %15.15s " , "Processing" );

		for( int i = 0 ; cipher_types[i] < 0x100 ; i++ )
			printf( "| %15.15s " , cipher_names[i] );
		printf( "| Result \n" );
		printf( " ----------------------------------------------" );
		printf( "|-----------------" );
		for( int i = 0 ; cipher_types[i] < 0x100 ; i++ )
			printf( "|-----------------" );
		printf( "|---------------\n" );
		nistheader = true;
	}
}
/*-------------------------------------------------------------------------------------	A.P.I.	*/
bool cryptanalysis_items( ca_eval_mode mode , const char *argv )
{
	reset_file( "log/cryptanalysis.trace.txt" );
	trace_open( "log/cryptanalysis.trace.txt" );

	ca_headers( "Cryptanalysis" );

	bool rc = true;

	const char *str = argv;
	while( str != NULL )
	{
		char *next = strchr( str , '-' );
		if( next != NULL )
			*next++ = '\0';
		const int i = atoi( str ) - 1;

		if( ca_fct_eval[i].eval != NULL )
		{
			//	Select the parameter to fit the imposed msg length
			for( int j = 0 ; j < sizeof( ca_param_test ) / sizeof( ca_param_test[0] ) ; j++ )
				if( ca_fct_eval[i].msg_size[(int)mode] < ca_param_test[j].msg_size )
				{
					struct ca_context *const ctx = ca_start( ca_param_test[j] , ca_fct_eval[i] , ca_fct_eval[i].msg_size[mode] , ca_fct_eval[i].eval_iter[mode] );
					const bool ans = ca_fct_eval[i].eval( ctx , ca_param_test[j] );
					rc &= ans;
					ca_end( ctx );
					break;
				}
		}

		str = next;
	}

	trace_close();

	return rc;
}

bool cryptanalysis_main( ca_eval_mode mode )
{
	trace_open( "log/cryptanalysis.trace.txt" );
	reset_file( CRYPTANALYSIS_REPORT_FILE );
	
	report_header( report_ca , mode == publish ? 4096 : 1024 );

	ca_headers( "Cryptanalysis" );

	bool rc = true;

	for( int i = 0 ; i < sizeof( ca_fct_eval ) / sizeof( ca_fct_eval[0] ) ; i++ )
	{
		if( ca_fct_eval[i].eval != NULL )
		{
			//	Select the parameter to fit the imposed msg length
			for( int j = 0 ; j < sizeof( ca_param_test ) / sizeof( ca_param_test[0] ) ; j++ )
				if( ca_fct_eval[i].msg_size[(int)mode] < ca_param_test[j].msg_size )
				{
					struct ca_context *const ctx = ca_start( ca_param_test[j] , ca_fct_eval[i] , ca_fct_eval[i].msg_size[mode] , ca_fct_eval[i].eval_iter[mode] );
					const bool ans = ca_fct_eval[i].eval( ctx , ca_param_test[j] );
					rc &= ans;
					ca_end( ctx );
					break;
				}

		}
	}

	report_trailer( report_ca );
	trace_close();
	return rc;
}
