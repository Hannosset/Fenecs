/*
 * Copyright 2027 Christophe Yves Marie Auguste Hannosset
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and limitations under the License.
 */
 /*
 *	fenecs_regression_test.c
 *	Compile: cc -O2 -o fenecs_test main.c Fenecs.c test_framework.c helpers.c platform_abstraction.c -lm
 */
#include "regtest.h"

const char *g_seed = "FenecsExtendedTestSeed_v2";

/*=====================================================================================	TEST CASES	*/
/*------------------------------------------------------------------------------------- 0. temporal factor confirmed	*/
TestCaseResult test_temporal_binding( void );
/*-------------------------------------------------------------------------------------	1. round-trip: various sizes	*/
TestCaseResult test_roundtrip_1byte( void );
TestCaseResult test_roundtrip_8bytes( void );
TestCaseResult test_roundtrip_64bytes( void );
TestCaseResult test_roundtrip_256bytes( void );
TestCaseResult test_roundtrip_1024bytes( void );
TestCaseResult test_roundtrip_4KB( void );
TestCaseResult test_roundtrip_64KB( void );
TestCaseResult test_roundtrip_1MB( void );
/*-------------------------------------------------------------------------------------	2. round-trip: different patterns	*/
TestCaseResult test_pattern_zeros( void );
TestCaseResult test_pattern_ones( void );
TestCaseResult test_pattern_sequence( void );
TestCaseResult test_pattern_alternate( void );
TestCaseResult test_pattern_text( void );
/*-------------------------------------------------------------------------------------	3. round-trip: different passwords	*/
TestCaseResult test_password_alt( void );
TestCaseResult test_password_zero_seed( void );
/*-------------------------------------------------------------------------------------	4. Determinism probe: independent calls	*/
TestCaseResult test_determinism( void );
/*-------------------------------------------------------------------------------------	5. Avalanche: 1-bit change -> different output	*/
TestCaseResult test_avalanche( void );
/*-------------------------------------------------------------------------------------	6. Wrong password rejection	*/
TestCaseResult test_wrong_password( void );
/*-------------------------------------------------------------------------------------	7. Serialization round-trip (memory)	*/
TestCaseResult test_serialize_memory( void );
/*-------------------------------------------------------------------------------------	8. Serialization round-trip (file)	*/
TestCaseResult test_serialize_file( void );
/*-------------------------------------------------------------------------------------	9. IOCTL: state transitions	*/
TestCaseResult test_ioctl_state( void );
/*-------------------------------------------------------------------------------------	10. IOCTL: get message length	*/
TestCaseResult test_ioctl_msglen( void );
/*-------------------------------------------------------------------------------------	11. IOCTL: get hashes	*/
TestCaseResult test_ioctl_hashes( void );
/*-------------------------------------------------------------------------------------	12. IOCTL: null handle rejected	*/
TestCaseResult test_ioctl_null_handle( void );
/*-------------------------------------------------------------------------------------	13. IOCTL: null param rejected	*/
TestCaseResult test_ioctl_null_param( void );
/*-------------------------------------------------------------------------------------	14. IOCTL: wrong paramlen rejected	*/
TestCaseResult test_ioctl_wrong_paramlen( void );
/*-------------------------------------------------------------------------------------	15. Edge: empty message rejected	*/
TestCaseResult test_edge_empty_message( void );
/*-------------------------------------------------------------------------------------	16. Edge: null source rejected	*/
TestCaseResult test_edge_null_source( void );
/*-------------------------------------------------------------------------------------	17. Edge: double read rejected	*/
TestCaseResult test_edge_double_read( void );
/*-------------------------------------------------------------------------------------	18. Double decrypt fails	*/
TestCaseResult test_double_decrypt( void );
/*-------------------------------------------------------------------------------------	19. Repeated alloc/free (no leaks)	*/
TestCaseResult test_repeated_alloc_free( void );
/*-------------------------------------------------------------------------------------	19b. Double close is harmless	*/
TestCaseResult test_double_close( void );
/*-------------------------------------------------------------------------------------	20. Light Fenecs round-trip	*/
TestCaseResult test_light_fenecs_roundtrip( void );
/*-------------------------------------------------------------------------------------	21. IOCTL: set/get flags + error return	*/
TestCaseResult test_ioctl_flags( void );
/*-------------------------------------------------------------------------------------	22 - 25. Benchmark: encrypt throughput	*/
TestCaseResult test_benchmark_encrypt_1KB( void );
TestCaseResult test_benchmark_encrypt_4KB( void );
TestCaseResult test_benchmark_encrypt_1MB( void );
TestCaseResult test_benchmark_encrypt_4MB( void );
//TestCaseResult test_boundary( void );

/*=====================================================================================	EDGE CASES	*/

/*-------------------------------------------------------------------------------------	23. Block size boundary: 255 vs 256	*/
TestCaseResult test_edge_block_boundary_255_256( void );
/*-------------------------------------------------------------------------------------	24. Block size boundary: 65535 vs 65536	*/
TestCaseResult test_edge_block_boundary_64K( void );
/*-------------------------------------------------------------------------------------	25. 1-bit key difference -> decryption fails	*/
TestCaseResult test_edge_key_sensitivity( void );
/*-------------------------------------------------------------------------------------	26. Corrupted serialized data rejected	*/
TestCaseResult test_edge_corrupted_serial( void );
/*-------------------------------------------------------------------------------------	27. Empty file for fenecs_fopen	*/
TestCaseResult test_edge_empty_file( void );
/*-------------------------------------------------------------------------------------	28. Truncated serialized data	*/
TestCaseResult test_edge_truncated_serial( void );
/*=====================================================================================	RANDOMIZATION	*/
/*-------------------------------------------------------------------------------------	29. Random sizes: 50 iterations	*/
TestCaseResult test_rand_sizes( void );
/*-------------------------------------------------------------------------------------	30. Random password + random pattern	*/
TestCaseResult test_rand_pwd_pattern( void );
/*-------------------------------------------------------------------------------------	31. Random IOCTL parameter modification	*/
TestCaseResult test_rand_ioctl_params( void );
/*=====================================================================================	STRESS TESTING	*/

/*-------------------------------------------------------------------------------------	32. Stress: 500 encrypt/decrypt cycles	*/
TestCaseResult test_stress_500_cycles( void );
/*-------------------------------------------------------------------------------------	33. Stress: mixed types in sequence	*/
TestCaseResult test_stress_mixed_types( void );
/*-------------------------------------------------------------------------------------	34. Stress: 16MB round-trip	*/
TestCaseResult test_stress_16MB( void );

/*-------------------------------------------------------------------------------------	35. Stress: serialize/deserialize 100x	*/
TestCaseResult test_stress_serial_100x( void );
/*=====================================================================================	FUZZ TESTING	*/
/*-------------------------------------------------------------------------------------	36. Fuzz: invalid IOCTL command	*/
TestCaseResult test_fuzz_invalid_ioctl( void );
/*-------------------------------------------------------------------------------------	37. Fuzz: test ioctl and return code	*/
TestCaseResult test_ioctl_and_return_codes( void );
/*-------------------------------------------------------------------------------------	38. Fuzz: bit-flipped ciphertext after open	*/
TestCaseResult test_fuzz_bitflip_ciphertext( void );
/*-------------------------------------------------------------------------------------	39. Fuzz: corrupted driver metadata	*/
TestCaseResult test_fuzz_corrupted_metadata( void );
/*-------------------------------------------------------------------------------------	40. Fuzz: IOCTL on closed handle	*/
TestCaseResult test_fuzz_ioctl_closed_handle( void );
/*-------------------------------------------------------------------------------------	41. Fuzz: fenecs_serialize_buffer on unencrypted handle	*/
TestCaseResult test_fuzz_write_unencrypted( void );
/*-------------------------------------------------------------------------------------	42. Fuzz: random bit positions in ciphertext (20 trials)	*/
TestCaseResult test_fuzz_random_bitflips( void );
/*=====================================================================================	SPECIFIC TESTING on various data size	*/
/*-------------------------------------------------------------------------------------	43. evaluate the latency with no diffusion, permutation and no loop	*/
TestCaseResult test_special_0_0_0( void );
/*-------------------------------------------------------------------------------------	44. evaluate the latency of the diffusion	*/
TestCaseResult test_special_1_0_0( void );
/*-------------------------------------------------------------------------------------	45. evaluate the latency of the permutation	*/
TestCaseResult test_special_0_1_0( void );
/*-------------------------------------------------------------------------------------	46. evaluate the latency of the feistel	*/
TestCaseResult test_special_0_0_1( void );
/*=====================================================================================	MAIN	*/
int main( void )
{
	platform_init();

	printf( "Seed: %s\n" , g_seed );

	TestSuite suite;
	TestSuiteStats stats;

	test_suite_init( &suite , "Fenecs Cipher Regression Test Suite" );

	/*	round-trip: sizes */
	test_suite_register( &suite , "roundtrip_1byte" , test_roundtrip_1byte , "1-byte message" , true );
	test_suite_register( &suite , "roundtrip_8bytes" , test_roundtrip_8bytes , "8-byte message" , true );
	test_suite_register( &suite , "roundtrip_64bytes" , test_roundtrip_64bytes , "64-byte message" , true );
	test_suite_register( &suite , "roundtrip_256bytes" , test_roundtrip_256bytes , "256-byte message" , true );
	test_suite_register( &suite , "roundtrip_1024bytes" , test_roundtrip_1024bytes , "1KB message" , true );
	test_suite_register( &suite , "roundtrip_4KB" , test_roundtrip_4KB , "4KB message" , true );
	test_suite_register( &suite , "roundtrip_64KB" , test_roundtrip_64KB , "64KB message" , false );
	test_suite_register( &suite , "roundtrip_1MB" , test_roundtrip_1MB , "1MB message" , false );

	/*	round-trip: patterns */
	test_suite_register( &suite , "pattern_zeros" , test_pattern_zeros , "all zeros" , true );
	test_suite_register( &suite , "pattern_ones" , test_pattern_ones , "all 0xFF" , true );
	test_suite_register( &suite , "pattern_sequence" , test_pattern_sequence , "0,1,2,...,255 repeating" , true );
	test_suite_register( &suite , "pattern_alternate" , test_pattern_alternate , "0x55/0xAA alternating" , true );
	test_suite_register( &suite , "pattern_text" , test_pattern_text , "text pattern" , true );

	/*	round-trip: passwords */
	test_suite_register( &suite , "password_alt" , test_password_alt , "alternate password" , true );
	test_suite_register( &suite , "password_zero_seed" , test_password_zero_seed , "zero-seed password" , true );

	/*	Cryptographic properties */
	test_suite_register( &suite , "determinism" , test_determinism , "independent encrypts yield distinct output (per-call IV)" , true );
	test_suite_register( &suite , "avalanche" , test_avalanche , "1-bit change -> different output" , true );

	/*	Security */
	test_suite_register( &suite , "temporal_binding" , test_temporal_binding , "5 sec round message" , true );
	test_suite_register( &suite , "wrong_password" , test_wrong_password , "wrong password rejection" , true );
	test_suite_register( &suite , "double_decrypt" , test_double_decrypt , "double decrypt fails" , true );

	/*	Serialization */
	test_suite_register( &suite , "serialize_memory" , test_serialize_memory , "memory serialize/deserialize" , true );
	test_suite_register( &suite, "serialize_file" , test_serialize_file , "file serialize/deserialize" , true );

	/*	IOCTL */
	test_suite_register( &suite , "ioctl_state" , test_ioctl_state , "state transitions" , true );
	test_suite_register( &suite , "ioctl_msglen" , test_ioctl_msglen , "get message length" , true );
	test_suite_register( &suite , "ioctl_hashes" , test_ioctl_hashes , "get original and ciphered hashes" , true );
	test_suite_register( &suite , "ioctl_null_handle" , test_ioctl_null_handle , "NULL handle rejected" , true );
	test_suite_register( &suite , "ioctl_null_param" , test_ioctl_null_param , "NULL param rejected" , true );
	test_suite_register( &suite , "ioctl_wrong_paramlen" , test_ioctl_wrong_paramlen , "wrong paramlen rejected" , true );
	test_suite_register( &suite , "ioctl_flags" , test_ioctl_flags , "set/get flags" , true );

	/*	Edge cases */
	test_suite_register( &suite , "edge_empty_message" , test_edge_empty_message , "empty message rejected" , true );
	test_suite_register( &suite , "edge_null_source" , test_edge_null_source , "NULL source rejected" , true );
	test_suite_register( &suite , "edge_double_read" , test_edge_double_read , "double read rejected" , true );
	test_suite_register( &suite , "edge_block_boundary_255_256" , test_edge_block_boundary_255_256 , "block size boundary 255/256" , true );
	test_suite_register( &suite , "edge_block_boundary_64K" , test_edge_block_boundary_64K , "block size boundary 64K" , false );
	test_suite_register( &suite , "edge_key_sensitivity" , test_edge_key_sensitivity , "1-bit key difference" , true );
	test_suite_register( &suite , "edge_corrupted_serial" , test_edge_corrupted_serial , "corrupted serialized data" , true );
	test_suite_register( &suite , "edge_empty_file" , test_edge_empty_file , "empty file for fenecs_fopen" , true );
	test_suite_register( &suite , "edge_truncated_serial" , test_edge_truncated_serial , "truncated serialized data" , true );

	/*	Stress / alloc */
	test_suite_register( &suite , "repeated_alloc_free" , test_repeated_alloc_free , "100x alloc/free no leaks" , false );
	test_suite_register( &suite , "double_close" , test_double_close , "double close is harmless, handle cleared" , false );

	/*	Variants */
	test_suite_register( &suite , "light_fenecs_roundtrip" , test_light_fenecs_roundtrip , "FENECS_LIGHT round-trip" , true );

	/*	Benchmark (informational) */
	test_suite_register( &suite , "benchmark_encrypt_1KB" , test_benchmark_encrypt_1KB , "encrypt throughput benchmark 1KB" , false );
	test_suite_register( &suite , "benchmark_encrypt_4KB" , test_benchmark_encrypt_4KB , "encrypt throughput benchmark 4KB" , false );
	test_suite_register( &suite , "benchmark_encrypt_1MB" , test_benchmark_encrypt_1MB , "encrypt throughput benchmark 1MB" , false );
	test_suite_register( &suite , "benchmark_encrypt_4MB" , test_benchmark_encrypt_4MB , "encrypt throughput benchmark 4MB" , false );
	//test_suite_register( &suite , "boundary_encrypt" , test_boundary , "encrypt round-trip boundary sweep" , false );

	/*	Randomization	*/
	test_suite_register( &suite , "rand_sizes_50" , test_rand_sizes , "50 random sizes round-trip" , false );
	test_suite_register( &suite , "rand_pwd_pattern_30" , test_rand_pwd_pattern , "30 random pwd+pattern combos" , false );
	test_suite_register( &suite , "rand_ioctl_params_20" , test_rand_ioctl_params , "20 random IOCTL param sets" , false );

	/*	Stress	*/
	test_suite_register( &suite , "stress_500_cycles" , test_stress_500_cycles , "500 encrypt/decrypt cycles" , false );
	test_suite_register( &suite , "stress_mixed_types" , test_stress_mixed_types , "30 mixed FENECS/DYNA/LIGHT" , false );
	test_suite_register( &suite , "stress_16MB" , test_stress_16MB , "16MB round-trip" , false );
	test_suite_register( &suite , "stress_serial_100x" , test_stress_serial_100x , "100x serialize/deserialize" , false );

	/*	Fuzz	*/
	test_suite_register( &suite , "fuzz_invalid_ioctl" , test_fuzz_invalid_ioctl , "invalid IOCTL command" , true );
	test_suite_register( &suite , "test_ioctl_and_return_codes" , test_ioctl_and_return_codes , "test ioctl values and return codes" , true );
	test_suite_register( &suite , "fuzz_bitflip_ciphertext" , test_fuzz_bitflip_ciphertext , "bit-flipped ciphertext" , true );
	test_suite_register( &suite , "fuzz_corrupted_metadata" , test_fuzz_corrupted_metadata , "corrupted driver metadata" , true );
	test_suite_register( &suite , "fuzz_ioctl_closed_handle" , test_fuzz_ioctl_closed_handle , "IOCTL on closed handle" , true );
	test_suite_register( &suite , "fuzz_write_unencrypted" , test_fuzz_write_unencrypted , "fenecs_serialize_buffer on unencrypted" , true );
	test_suite_register( &suite , "fuzz_random_bitflips_20" , test_fuzz_random_bitflips , "20 random bitflip trials" , false );

	/*	Special	*/
	test_suite_register( &suite , "base_latency" , test_special_0_0_0 , "base latency of the model" , false );
	test_suite_register( &suite , "diffusion_latency" , test_special_1_0_0 , "diffusion latency of the model" , false );
	test_suite_register( &suite , "permutation_latency" , test_special_0_1_0 , "permutation latency of the model" , false );
	test_suite_register( &suite , "feistel_latency" , test_special_0_0_1 , "feistel latency of the model" , false );

	/*	Run */
	int ret = test_suite_run( &suite , &stats );
	test_suite_print_results( &suite , &stats );
	test_suite_cleanup( &suite );
	platform_cleanup();

	/*	Pause only for an interactive run: CI / redirected output exits cleanly */
	if( platform_stdin_is_tty() )
	{
		printf( "\n\n\t<press key to close>\n" );
		getchar();
	}

	return ret;
}
