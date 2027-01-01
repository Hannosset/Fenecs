/**
 *  PROJECT Shangri-La Network
 *    @file cryptanalysis.h
 *   @brief shared scaffolding for the FENECS cryptanalysis suites.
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
 /*
 * cryptanalysis.h - shared scaffolding for the FENECS cryptanalysis suites.
 *
 * The message size is a runtime parameter from 256 bytes to 1 GB, so:
 *
 *   - no test assumes MSG_SIZE, and no _buffer is a fixed-size array;
 *   - output bytes are SAMPLED (ca_pick_offsets), not covered, so statistics stay bounded at any size;
 *   - swept plaintext bits are toggled in place and restored, so no plaintext copy is made per cube point;
 *   - only the sampled offsets are XOR-accumulated, so no msg_size-wide XOR pass is needed.
 *
  *  Everything is scored as an exact binomial upper tail against the null "random permutation", Bonferroni-corrected over the sampled bytes.
  *  That replaces the old whole-block "is the XOR sum zero" test, which has probability 2^-nbits under the null and so essentially never fired.
 *
 * The framework PRNG is reused; there is no private generator here.
 */
#ifndef __CRYPTANALYSIS_H_INCLUDED__
#define __CRYPTANALYSIS_H_INCLUDED__

 /* Per-suite false-positive budget, split over the sampled bytes. */
#define CA_ALPHA 1.0e-3


#ifdef __cplusplus
extern "C" {
#endif
	//-------------------------------------------------------------------------------------	INLINES	
/**
 *  Smallest k with P(Poisson(lam) >= k) * n_trials <= CA_ALPHA. Iterates the pmf upward; returns n_trials-safe floor for degenerate input.
 */
	static inline int wide_threshold( const double lam , const double n_trials )
	{
		double pmf = exp( -lam );		/* P(X = 0) */
		double cum = pmf;				/* P(X <= k-1), starts at k = 1 */
		for( int k = 1 ; k < 64 ; k++ )
		{
			if( (1.0 - cum) * n_trials <= CA_ALPHA )
				return k;
			pmf *= lam / (double)k;
			cum += pmf;
		}
		return 64;
	}
	/**
	 *  P(X >= k) for Binomial(n, p), computed by upward pmf iteration. n <= 512 and p = 1/256 ? no underflow concerns at these scales.
	 */
	static inline double binom_tail_ge( const uint32_t n , const double p , const uint32_t k )
	{
		if( k == 0 )
			return 1.0;
		double pmf = pow( 1.0 - p , (double)n );
		double cum = pmf;		/* P(X <= k-1), starts at k = 1 */
		for( uint32_t i = 1 ; i < k ; i++ )
		{
			pmf *= (double)(n - i + 1) / (double)i * (p / (1.0 - p));
			cum += pmf;
		}
		return 1.0 - cum;
	}
	/**
	 *  Sample `samples` evenly spread bytes of `src` into `dst` (the house idiom: ((size_t)j * num_bytes) / samples).
	 */
	static inline void pick_sampled( const struct ca_context *const ctx , const uint8_t *const src , uint8_t *const dst , const size_t samples )
	{
		for( int j = 0 ; j < samples ; j++ )
		{
			const size_t o = ((size_t)j * ctx->num_bytes) / (size_t)samples;
			dst[j] = src[o];
		}
	}


#ifdef __cplusplus
}
#endif

//	FROM THIS POINT THE FOLLOWING WILL BE OUTDATED...
//	*************************************************
/**
 *  Trial budget x wrong-key budget for the meet-in-the-middle suite, tiered by payload size.
 *  Shared so the plan (ca_plan_for) and any fallback path agree on one ladder.
 */
static inline void mitm_budget( const size_t msg_size , size_t *const trials , size_t *const keys )
{
	if( msg_size <= 1024 )
	{
		*trials = 128; *keys = 64;
	}
	else if( msg_size <= 64 * 1024 )
	{
		*trials = 64; *keys = 32;
	}
	else if( msg_size <= 1024 * 1024 )
	{
		*trials = 32; *keys = 32;
	}
	else if( msg_size <= 16 * 1024 * 1024 )
	{
		*trials = 16; *keys = 16;
	}
	else if( msg_size <= 256 * 1024 * 1024 )
	{
		*trials = 8; *keys = 8;
	}
	else
	{
		*trials = 4; *keys = 4;
	}
}

#define CA_MAX_SAMPLES 1024

enum
{
	CA_ERROR = -1 , CA_FAIL = 0 , CA_PASS = 1
};

/*
 *  Size-tiered plan. sweep_bits is 8 (byte) while a block is small and 4 (nibble) once a single encryption costs a gigabyte, so the per-byte trial count stays usable instead of collapsing to one.
 */
typedef struct
{
	size_t msg_size;
	int sweep_bits;
	int positions;
	int trials;
	int samples;
	int hodiff_trials[4];
	int slide_samples;
	int slide_bits;
	int mitm_trials;								/* double-encryption trials (meet-in-the-middle) */
	int mitm_keys;									/* wrong-key candidates per trial */
} ca_plan;

static inline void ca_plan_for( size_t msg_size , ca_plan *pl )
{
	pl->msg_size = msg_size ? msg_size : 1;

	if( msg_size <= 1024 )
	{
		pl->sweep_bits = 8; pl->positions = 4; pl->trials = 8;
		pl->samples = (int)msg_size;
		pl->hodiff_trials[0] = 256; pl->hodiff_trials[1] = 128;
		pl->hodiff_trials[2] = 64;  pl->hodiff_trials[3] = 16;
		pl->slide_samples = 96; pl->slide_bits = 64;
	}
	else if( msg_size <= 64 * 1024 )
	{
		pl->sweep_bits = 8; pl->positions = 3; pl->trials = 6;
		pl->samples = 512;
		pl->hodiff_trials[0] = 128; pl->hodiff_trials[1] = 64;
		pl->hodiff_trials[2] = 32;  pl->hodiff_trials[3] = 8;
		pl->slide_samples = 64; pl->slide_bits = 32;
	}
	else if( msg_size <= 1024 * 1024 )
	{
		pl->sweep_bits = 8; pl->positions = 2; pl->trials = 4;
		pl->samples = 256;
		pl->hodiff_trials[0] = 64; pl->hodiff_trials[1] = 32;
		pl->hodiff_trials[2] = 16; pl->hodiff_trials[3] = 4;
		pl->slide_samples = 32; pl->slide_bits = 16;
	}
	else if( msg_size <= 16 * 1024 * 1024 )
	{
		pl->sweep_bits = 4; pl->positions = 3; pl->trials = 8;
		pl->samples = 128;
		pl->hodiff_trials[0] = 32; pl->hodiff_trials[1] = 16;
		pl->hodiff_trials[2] = 8;  pl->hodiff_trials[3] = 2;
		pl->slide_samples = 16; pl->slide_bits = 8;
	}
	else if( msg_size <= 256 * 1024 * 1024 )
	{
		pl->sweep_bits = 4; pl->positions = 2; pl->trials = 8;
		pl->samples = 64;
		pl->hodiff_trials[0] = 16; pl->hodiff_trials[1] = 8;
		pl->hodiff_trials[2] = 4;  pl->hodiff_trials[3] = 1;
		pl->slide_samples = 8; pl->slide_bits = 4;
	}
	else
	{
		pl->sweep_bits = 4; pl->positions = 1; pl->trials = 8;
		pl->samples = 32;
		pl->hodiff_trials[0] = 8; pl->hodiff_trials[1] = 4;
		pl->hodiff_trials[2] = 2; pl->hodiff_trials[3] = 1;
		pl->slide_samples = 4; pl->slide_bits = 4;
	}

	if( (size_t)pl->samples > msg_size )
		pl->samples = (int)msg_size;
	if( pl->samples < 1 )
		pl->samples = 1;
	if( (size_t)pl->positions > msg_size )
		pl->positions = (int)msg_size;
	if( pl->positions < 1 )
		pl->positions = 1;
	if( pl->slide_samples < 1 )
		pl->slide_samples = 1;
}

/* Deterministic, evenly spread, duplicate-free sample offsets. */
static inline void ca_pick_offsets( size_t *pos , int n , size_t msg_size )
{
	int i;
	for( i = 0; i < n; i++ )
		pos[i] = (msg_size <= (size_t)n) ? (size_t)i
		: ((size_t)i * msg_size) / (size_t)n;
}

/* Bulk random fill from the framework PRNG. */
static inline void ca_random( uint8_t *buf , size_t n )
{
	size_t i = 0;
	while( i + 8 <= n )
	{
		uint64_t v = prng_next64();
		memcpy( buf + i , &v , 8 );
		i += 8;
	}
	if( i < n )
	{
		uint64_t v = prng_next64();
		memcpy( buf + i , &v , n - i );
	}
}

/* k distinct bit positions in [0, nbits). */
static inline void ca_pick_random_bits( int *bits , int k , size_t nbits )
{
	int i , j , dup;
	uint64_t n = (uint64_t)nbits;
	uint64_t limit = UINT64_MAX - (UINT64_MAX % n);

	for( i = 0; i < k; i++ )
	{
		do
		{
			uint64_t r;
			dup = 0;
			do
			{
				r = prng_next64();
			} while( r >= limit );
			bits[i] = (int)(r % n);
			for( j = 0; j < i; j++ )
				if( bits[j] == bits[i] )
				{
					dup = 1; break;
				}
		} while( dup );
	}
}
/*
 * Exact binomial upper tail P( X >= k ), X ~ Binomial(n, p).
 *
 *  Computed in log space: the previous implementation summed the pmf forward from pmf(0) = (1-p)^n, which underflows to 0.0 once n exceeds ~1075 at p = 0.5.
 *  A returned 0.0 reads as "impossibly significant" and fails every cipher, including the verified AES baseline, so the SAC gate was dead.
 *
 *   - k above the mean: sum pmf(k..n) upward; terms decay, the running sum is stable;
 *   - k at or below the mean: the tail is >= ~0.5 and can never cross a sane gate, so return 1.0 without summing;
 *   - the binomial coefficient is built as a sum of logs over the shorter factor side, so no lgamma is needed and the code stays portable.
 */
static inline double ca_log_binom_coef( uint32_t n , uint32_t k )
{
	double l = 0.0;
	uint32_t i , m;

	if( k > n - k )
	{
		m = n - k;						/* C(n,k) == C(n,n-k) */
		for( i = 1; i <= m; i++ )
			l += log( (double)(k + i) / (double)i );
	}
	else
	{
		m = k;
		for( i = 1; i <= m; i++ )
			l += log( (double)(n - k + i) / (double)i );
	}
	return l;
}

static inline double ca_binom_upper_tail( uint32_t k , uint32_t n , double p )
{
	double pmf , sum , q = 1.0 - p;
	uint32_t i;

	if( k == 0 ) return 1.0;
	if( k > n ) return 0.0;
	if( p <= 0.0 ) return 0.0;
	if( p >= 1.0 ) return 1.0;
	if( (double)k <= (double)n * p )
		return 1.0;						/* tail >= ~0.5: above any sane gate */

	pmf = exp( ca_log_binom_coef( n , k )
		+ (double)k * log( p ) + (double)(n - k) * log( q ) );

	sum = 0.0;
	for( i = k; i <= n && pmf > 0.0; i++ )
	{
		sum += pmf;
		if( sum > 1.0 ) return 1.0;		/* float drift guard */
		pmf *= (double)(n - i) / (double)(i + 1) * p / q;
	}
	return (sum < 1.0) ? sum : 1.0;
}

/*
 *  One encryption under an explicit key. The cipher must produce exactly msg_size bytes; anything else is an extraction error, not a property.
 */
static inline int ca_encrypt( size_t ftype , const uint64_t key[8] ,
	const uint8_t *pt , size_t msg_size , uint8_t *ct , const char **why )
{
	size_t cap = msg_size;

	if( !fenecs_encrypt( ftype , key , pt , msg_size , ct , &cap ) )
	{
		*why = "fenecs_encrypt returned false";
		return 0;
	}
	if( cap != msg_size )
	{
		*why = "fenecs_encrypt produced a different length";
		return 0;
	}
	return 1;
}

/*
 *  Gate that must pass before any statistic is computed.
 *  Determinism is the one that matters: fenecs_encrypt exposes no handle, so rounding cannot be forced and the cipher default has to hold.
 *  Probing at a fixed small size keeps the cost independent of the message size.
 */
static inline int ca_cipher_probe( size_t ftype , size_t probe , char *msg , size_t msglen )
{
	uint8_t *pt = (uint8_t *)malloc( probe );
	uint8_t *a = (uint8_t *)malloc( probe );
	uint8_t *b = (uint8_t *)malloc( probe );
	uint64_t k1[8] , k2[8];
	const char *why;
	int rc = 0;

	if( !pt || !a || !b )
	{
		snprintf( msg , msglen , "out of memory" ); goto done;
	}

	ca_random( (uint8_t *)k1 , sizeof( k1 ) );
	memcpy( k2 , k1 , sizeof( k2 ) );
	k2[0] ^= 1;
	ca_random( pt , probe );

	if( !ca_encrypt( ftype , k1 , pt , probe , a , &why ) )
	{
		snprintf( msg , msglen , "encrypt failed: %s" , why ); goto done;
	}
	if( !ca_encrypt( ftype , k1 , pt , probe , b , &why ) )
	{
		snprintf( msg , msglen , "repeat failed: %s" , why ); goto done;
	}
	if( memcmp( a , b , probe ) != 0 )
	{
		snprintf( msg , msglen , "NON-DETERMINISTIC for identical key+plaintext" ); goto done;
	}
	if( !ca_encrypt( ftype , k2 , pt , probe , b , &why ) )
	{
		snprintf( msg , msglen , "key-flip failed: %s" , why ); goto done;
	}
	if( memcmp( a , b , probe ) == 0 )
	{
		snprintf( msg , msglen , "ciphertext unchanged by a key bit flip" ); goto done;
	}
	if( memcmp( a , pt , probe ) == 0 )
	{
		snprintf( msg , msglen , "ciphertext equals plaintext" ); goto done;
	}

	rc = 1;
done:
	free( pt ); free( a ); free( b );
	return rc;
}

static inline int ca_run_probes( size_t probe )
{
	int p , bad = 0;
	char msg[192];

	printf( "--- Self-test (determinism / key sensitivity / non-identity) ---\n" );
	for( p = 0; p < (int)NUM_CIPHER; p++ )
	{
		if( ca_cipher_probe( cipher_types[p] , probe , msg , sizeof( msg ) ) )
			printf( "  [%-16s] OK\n" , cipher_names[p] );
		else
		{
			printf( "  [%-16s] FAIL - %s\n" , cipher_names[p] , msg );
			bad++;
		}
	}
	printf( "\n" );
	return bad;
}

/*
 *  Sweep a k-bit cube: XOR the ciphertexts of all 2^k assignments of those bits into acc at the sampled output offsets.
 *  Bits are toggled in place and restored, so no plaintext copy is made per cube point.
 *  Serves the integral test (k low bits inside one byte), the higher-order differential test (k arbitrary bits) and the LIGHT investigation.
 */
static inline int ca_run_cube( size_t ftype , const uint64_t key[8] , uint8_t *pt ,
	uint8_t *ct , const int *bits , int k , const size_t *opos , int ns ,
	size_t msg_size , uint8_t *acc , const char **why )
{
	int v , j , s;
	uint8_t saved[8];

	for( j = 0; j < k; j++ )
		saved[j] = (uint8_t)((pt[bits[j] / 8] >> (bits[j] % 8)) & 1u);

	memset( acc , 0 , (size_t)ns );

	for( v = 0; v < (1 << k); v++ )
	{
		for( j = 0; j < k; j++ )
		{
			uint8_t *b = &pt[bits[j] / 8];
			uint8_t m = (uint8_t)(1u << (bits[j] % 8));
			*b = (((v >> j) & 1u) != 0) ? (uint8_t)(*b | m) : (uint8_t)(*b & ~m);
		}
		if( !ca_encrypt( ftype , key , pt , msg_size , ct , why ) )
		{
			for( j = 0; j < k; j++ )
			{
				uint8_t *b = &pt[bits[j] / 8];
				uint8_t m = (uint8_t)(1u << (bits[j] % 8));
				*b = saved[j] ? (uint8_t)(*b | m) : (uint8_t)(*b & ~m);
			}
			return 0;
		}
		for( s = 0; s < ns; s++ ) acc[s] ^= ct[opos[s]];
	}

	for( j = 0; j < k; j++ )
	{
		uint8_t *b = &pt[bits[j] / 8];
		uint8_t m = (uint8_t)(1u << (bits[j] % 8));
		*b = saved[j] ? (uint8_t)(*b | m) : (uint8_t)(*b & ~m);
	}
	return 1;
}

/*
 *  Driver: `trials` cubes of k bits, zero sums counted per sampled byte, worst exact p-value returned.
 *  fixed_bits NULL means the positions are redrawn for every cube.
 */
static inline double ca_run_cube_family( size_t ftype , const ca_plan *pl , int k ,
	int trials , const int *fixed_bits , uint8_t *pt , uint8_t *ct ,
	uint8_t *acc , const size_t *opos , uint32_t *cnt , int *fail )
{
	const int ns = pl->samples;
	const size_t nbits = pl->msg_size * 8;
	const char *why = NULL;
	double worst = 1.0;
	int t , s , bits[8];
	uint32_t n = 0;

	memset( cnt , 0 , (size_t)ns * sizeof( uint32_t ) );
	*fail = 0;

	for( t = 0; t < trials; t++ )
	{
		uint64_t key[8];

		if( fixed_bits ) memcpy( bits , fixed_bits , (size_t)k * sizeof( int ) );
		else ca_pick_random_bits( bits , k , nbits );

		ca_random( (uint8_t *)key , sizeof( key ) );
		ca_random( pt , pl->msg_size );

		if( !ca_run_cube( ftype , key , pt , ct , bits , k , opos , ns ,
			pl->msg_size , acc , &why ) )
		{
			*fail = 1;
			return -1.0;
		}
		for( s = 0; s < ns; s++ ) if( acc[s] == 0 ) cnt[s]++;
		n++;
	}

	for( s = 0; s < ns; s++ )
	{
		double p = ca_binom_upper_tail( cnt[s] , n , 1.0 / 256.0 );
		if( p < worst ) worst = p;
	}
	return worst;
}
static inline uint32_t ca_popcount_byte( uint8_t b )
{
	uint32_t v = b;
	v -= (v >> 1) & 0x55u;
	v = (v & 0x33u) + ((v >> 2) & 0x33u);
	return (v + (v >> 4)) & 0x0Fu;
}

static inline uint32_t ca_popcount64( uint64_t v )
{
	v -= (v >> 1) & 0x5555555555555555ULL;
	v = (v & 0x3333333333333333ULL) + ((v >> 2) & 0x3333333333333333ULL);
	v = (v + (v >> 4)) & 0x0F0F0F0F0F0F0F0FULL;
	return (uint32_t)((v * 0x0101010101010101ULL) >> 56);
}

/*
 *  Hamming weight over a _buffer. Returns uint64_t because a 1 GB message holds up to 8.6e9 set bits, well past INT_MAX.
 */
static inline uint64_t ca_popcount( const uint8_t *buf , size_t n )
{
	uint64_t c = 0;
	size_t i = 0;

	while( i + 8 <= n )
	{
		uint64_t v;
		memcpy( &v , buf + i , 8 );     /* memcpy: no alignment assumption */
		c += ca_popcount64( v );
		i += 8;
	}
	for( ; i < n; i++ ) c += ca_popcount_byte( buf[i] );
	return c;
}
/* Suite entry points. */
int ca_suite_advanced( size_t msg_size );
int ca_suite_light( size_t msg_size );
int ca_suite_sidechannel( size_t msg_size );
int ca_suite_cross_cipher( size_t msg_size );
int fenecs_largeblock_crypto( size_t msg_size );

#endif /* __CRYPTANALYSIS_H_INCLUDED__ */