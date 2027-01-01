/**
 *  PROJECT Shangri-La Network
 *    @file ca_12_slide_rotational.c
 *   @brief slide / rotational screen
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
 * What: the slide / rotational screen - three words under one password *  per iteration.
 *  ROTB: per trial a fresh random message x, C1 = E(x), x rotated by one byte in place, C2 = E(rot(x));
 *  each sampled byte of C2 must equal the corresponding byte of C1 at the +1 partner offset.
 *  ROTB2: the same trial shape with a one-bit cyclic rotation of the whole message;
 *  the expected byte is assembled from C1's bytes at the offset and its +1 partner.
 *  SLIDE: a pool of `pool` windows (SLIDE_WIN plaintext bytes and their ciphertexts, one encryption per member) under the same password;
 *  for every pool pair and every candidate window-local byte rotation, a P-gate on slide_bits gate bits, then the full C-screen over the window with early exit.
 *
 * SIGNALS (one-sided):
 *  - ROT-MATCH excess (main): pooled z over both rotation words, gate 5.0 (one pooled test per iteration); per-byte z DISPLAY ONLY.
 *  - WIDE: one trial-word with >= k matching bytes (Poisson, budget-calibrated); any occurrence flags.
 *  - FULL-MESSAGE: every sampled byte matches in one trial-word - null 256^{-samples}; any occurrence flags.
 *  - SLID PAIR: gate 2^{-slide_bits}, then the window screen at 256^{-(SLIDE_WIN - gate_bits)}; the count IS the test, no z-gate.
 *  Any occurrence is a measurement, never a fault.
 *
 *  WHY: rotation equivariance and slid pairs are structural degeneracies the differential,
 *  integral and invariant screens cannot see - those score within-one-permutation behavior, not relations BETWEEN permutations.
 *  FENECS note: a rotated plaintext re-derives the whole configuration through the message-dependent KDF,
 *  so a classical full-message slid pair cannot exist by construction; a hit therefore means a rotation-equivariant core (rotB / rotB2),
 *  or a configuration that ignores its message, or a period in the derived configuration - the one degeneration class the rest of the battery is blind to.
 *
 *  NULL: per sampled byte, C2 == rot(C1) holds with p = 1/256 for a random permutation;
 *  the pooled z uses the binomial null over the 2 x trials x samples byte comparisons the two words make.
 *
 *  COST: trials x 3 + pool encryptions per cipher per iteration - the two rotation words share each trial's first ciphertext,
 *  the pool costs one encryption per member.
 *  The middle of the structural ladder.
 *
 *  CAVEATS: only byte and one-bit cyclic rotations are probed; the slide word probes WINDOW-LOCAL rotation equivariance (SLIDE_WIN byte windows),
 *  not a global message slide - a global slid pair x_j = rot_r(x_i) needs full-message storage, out of the static-_buffer budget.
 *  The two rotation words share each trial's first ciphertext, so within-iteration counts correlate - in the conservative direction.
 *  Sampled offsets collide if samples exceeds the message; samples are clamped.
 *  Below SLIDE_WIN x 2 payload bytes the slide word is skipped and counted in n_skip;
 *  below two payload bytes the suite aborts without ca_end_eval per the fault policy.
 */

#define MAX_ROT_SAMPLES		512	// sampled-byte cap for the rotation words
#define MAX_SLIDE_SAMPLES	256	// pool cap: 256 members x 2 x 64 B = 32 KB static
#define SLIDE_WIN			64	// window bytes stored per pool member
#define SLIDE_CANDIDATES	32	// candidate window rotations per pair

 //	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;						// cipher index - the report keys its section by it
	double z_pool;					// pooled rotation-match z - the per-iteration gate (5.0)
	double max_byte_z;				// worst per-byte rotation-match z - DISPLAY ONLY
	int byte_at;					// sampled byte carrying the worst z
	uint32_t n_rotb;				// byte-word match events, cumulative over the run
	uint32_t n_rotb2;				// bit-word match events, cumulative over the run
	uint32_t n_wide;				// wide events, cumulative - any occurrence flags
	int wide_at;					// first wide event: trial index + 1 (0 = none)
	uint32_t n_full;				// full-message matches - null 256^{-samples}
	uint32_t n_gate;				// diagnostic: P-gate passes in the pool
	uint32_t n_slid;				// slid-pair events - the count IS the test
	int slid_i;						// first slid pair: member i
	int slid_j;						// first slid pair: member j (0 = none; j >= 1 always)
	int slid_r;						// first slid pair: candidate window rotation
	uint32_t n_skip;				// iterations with the slide word skipped (small payload)
	bool rc;						// per-iteration verdict
};

 //	-------------------------------------------------------------------------------------	LOCAL VARIABLES
static double gate_rot = 5.0;				// pooled z-gate, set once per pass (5.0 - one pooled test)

 //	-------------------------------------------------------------------------------------	LOCAL BUFFERS
static uint8_t c1a[MAX_ROT_SAMPLES];	// C1 at each sampled offset
static uint8_t c1b[MAX_ROT_SAMPLES];	// C1 at each offset's +1 partner
static size_t offs[MAX_ROT_SAMPLES];	// sampled offsets into the payload
static uint16_t bc[MAX_ROT_SAMPLES];	// per-byte match tally, both words pooled
static uint8_t pwin[MAX_SLIDE_SAMPLES][SLIDE_WIN];	// pool: plaintext windows
static uint8_t cwin[MAX_SLIDE_SAMPLES][SLIDE_WIN];	// pool: ciphertext windows

 //	-------------------------------------------------------------------------------------	LOCAL INLINE
/**
 * What: rotates the whole message left by one byte, in place.
 * WHY: rotB's probe relation - the expected ciphertext is E of the
 *  byte-rotated plaintext, byte k sitting at the +1 partner offset.
 */
static inline void rot1_byte( uint8_t *const buf , const size_t n )
{
	const uint8_t first = buf[0];
	for( size_t i = 0 ; i + 1 < n ; i++ )
		buf[i] = buf[i + 1];
	buf[n - 1] = first;
}

/**
 * What: the exact inverse of rot1_byte, restoring the trial's plaintext.
 * WHY: the next word must start from the original x - a stale rotation would make both words measure a shifted message instead of two independent probes of the same one.
 */
static inline void unrot1_byte( uint8_t *const buf , const size_t n )
{
	const uint8_t last = buf[n - 1];
	for( size_t i = n - 1 ; i > 0 ; i-- )
		buf[i] = buf[i - 1];
	buf[0] = last;
}

/**
 * What: rotates the whole message left by one bit, in place - bit p of the result is bit p + 1 of the input, the last bit wraps to bit 0.
 * WHY: rotB2's probe relation - the bit-level equivariance probe that catches ARX-flavored round functions (the rotational-cryptanalysis family) a byte-rotation word cannot see.
 */
static inline void rot1_bit( uint8_t *const buf , const size_t n )
{
	uint8_t carry = (uint8_t)(buf[0] & 1);	// old bit 0 wraps to the last byte's bit 7
	for( size_t i = n ; i > 0 ; i-- )
	{
		const size_t j = i - 1;
		const uint8_t next = (uint8_t)(buf[j] & 1);
		buf[j] = (uint8_t)((buf[j] >> 1) | (uint8_t)(carry << 7));
		carry = next;
	}
}

/**
 * What: the exact inverse of rot1_bit, restoring the trial's plaintext.
 * WHY: the pool word and the next trial must start from the original x.
 */
static inline void unrot1_bit( uint8_t *const buf , const size_t n )
{
	uint8_t carry = (uint8_t)(buf[n - 1] >> 7);	// old last bit wraps to byte 0's bit 0
	for( size_t i = 0 ; i < n ; i++ )
	{
		const uint8_t next = (uint8_t)(buf[i] >> 7);
		buf[i] = (uint8_t)((buf[i] << 1) | carry);
		carry = next;
	}
}

/**
 * What: prints the experiment description - words, budget, gates, nulls, and the FENECS configuration note.
 * WHY: tells the trace's readers what test produced the lines below, with which budget and under which nulls - 
 *		without it the numbers cannot be interpreted later without reading the source, and the FENECS note prevents misreading the slide null.
 */
static inline void trace_header( struct ca_context *const ctx , const struct ca_params param )
{
	char tmp[20] = { 0 };
	format_size( ctx->num_bytes , tmp , sizeof( tmp ) );

	const int n_trials = param.diff_s > 0 ? (int)param.diff_s : 1;
	const int samples = param.samples > MAX_ROT_SAMPLES ? MAX_ROT_SAMPLES : (int)param.samples;
	const int pool = param.slide_samples > 0
		? (int)(param.slide_samples > MAX_SLIDE_SAMPLES ? MAX_SLIDE_SAMPLES : param.slide_samples) : 64;
	const int gate_bits = param.slide_bits > 0 && param.slide_bits <= SLIDE_WIN ? (int)param.slide_bits : 8;
	const int k_wide = wide_threshold( (double)samples / 256.0 , 2.0 * n_trials );

	trace_fmt( ": Data %s, %d trials x 2 rotation words (byte, bit), %d sampled bytes, slide pool %d x %d B\n"
		, tmp , n_trials , samples , pool , SLIDE_WIN );
	trace_fmt( "  - Null: per sampled byte C2 == rot(C1) at p = 1/256; pooled z gate %.2f (one pooled test)\n"
		, gate_rot );
	trace_fmt( "  Wide: a trial-word with >= %d matching bytes flags (Poisson, budget-calibrated); full-message\n"
		, k_wide );
	trace_fmt( "    match is 256^{-%d}; a slid pair is gate 2^{-%d} x screen 256^{-%d} - the count IS the test.\n"
		, samples , gate_bits , SLIDE_WIN - gate_bits );
	trace_fmt( "  FENECS: a rotated plaintext re-derives the whole configuration (message-dependent KDF), so a\n" );
	trace_fmt( "  classical full-message slid pair cannot exist by construction; the slide word probes\n" );
	trace_fmt( "  window-local rotation equivariance within one configuration. A hit = an equivariant core.\n\n" );
}

 //	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
/**
 * What: the suite body - n_trials rotation trials (each one fresh message, three encryptions, two words scored per sampled byte) 
 *		and one slide pool of `pool` windowed members searched pairwise over the candidate rotations; the verdict is the per-iteration fold.
 * WHY: this is where the suite's question gets answered - did any rotation relation survive the cipher, did any pool pair slide; 
 *		the tallies are what the verdict and the report are made of.
 */
static struct result eval_slide_rotational( struct ca_context *const ctx , const struct ca_params param , const uint64_t pwd[8] , struct result results )
{
	const size_t num_bytes = ctx->num_bytes;
	int samples = param.samples > 0 ? (int)param.samples : 256;
	if( samples > MAX_ROT_SAMPLES )
		samples = MAX_ROT_SAMPLES;
	if( samples > (int)num_bytes )
		samples = (int)num_bytes;	// offsets must not collide - the ca_10 lesson
	const int n_trials = param.diff_s > 0 ? (int)param.diff_s : 1;
	int pool = param.slide_samples > 0 ? (int)param.slide_samples : 64;
	if( pool > MAX_SLIDE_SAMPLES )
		pool = MAX_SLIDE_SAMPLES;
	int gate_bits = param.slide_bits > 0 ? (int)param.slide_bits : 8;
	if( gate_bits > SLIDE_WIN )
		gate_bits = SLIDE_WIN;
	const double p0 = 1.0 / 256.0;
	const int k_wide = wide_threshold( (double)samples * p0 , 2.0 * n_trials );
	const char *const max_iteration = init_progress( (size_t)n_trials * 3 + (size_t)pool );
	const bool pool_ok = num_bytes >= SLIDE_WIN * 2;	// two distinct windows minimum
	size_t count = 0;
	uint64_t n_match = 0;
	uint32_t it_wide = 0;
	uint32_t it_full = 0;
	uint32_t it_slid = 0;

	for( int k = 0 ; k < samples ; k++ )
		bc[k] = 0;	// per-byte tally is per-iteration - the fold only carries the counters

	for( int t = 0 ; t < n_trials ; t++ )
	{
		ca_processing( ctx , update_progress( ++count , max_iteration ) );
		ca_gen_input( ctx );
		ca_encode( results.cipher , ctx , pwd );	// C1 - shared by both words

		for( int k = 0 ; k < samples ; k++ )	// snapshot C1 at the offsets and their +1 partners
		{
			const size_t o = ((size_t)k * num_bytes) / samples;
			offs[k] = o;
			c1a[k] = ctx->enc_text[o];
			c1b[k] = ctx->enc_text[(o + 1) % num_bytes];
		}

		ca_processing( ctx , update_progress( ++count , max_iteration ) );
		rot1_byte( ctx->text , num_bytes );
		ca_encode( results.cipher , ctx , pwd );	// C2 under the byte rotation
		int m1 = 0;
		for( int k = 0 ; k < samples ; k++ )
			if( ctx->enc_text[offs[k]] == c1b[k] )
			{
				m1++;
				results.n_rotb++;
				n_match++;
				bc[k]++;
			}

		unrot1_byte( ctx->text , num_bytes );	// restore before the bit word

		ca_processing( ctx , update_progress( ++count , max_iteration ) );
		rot1_bit( ctx->text , num_bytes );
		ca_encode( results.cipher , ctx , pwd );	// C2 under the bit rotation
		int m2 = 0;
		for( int k = 0 ; k < samples ; k++ )
		{
			// expected byte: bit p of rot(C1) is bit p + 1 of C1 - assembled from the two snapshots
			const uint8_t exp = (uint8_t)((c1a[k] >> 1) | (uint8_t)(c1b[k] << 7));
			if( ctx->enc_text[offs[k]] == exp )
			{
				m2++;
				results.n_rotb2++;
				n_match++;
				bc[k]++;
			}
		}
		unrot1_bit( ctx->text , num_bytes );

		if( m1 >= k_wide || m2 >= k_wide )
		{
			it_wide++;
			if( results.wide_at == 0 )
				results.wide_at = t + 1;	// +1: 0 stays the none-sentinel
		}
		if( m1 == samples || m2 == samples )
			it_full++;
	}

	// per-byte z over both words pooled: null Binomial(2 x trials, 1/256)
	{
		const double mu_b = 2.0 * n_trials * p0;
		const double sd_b = sqrt( mu_b * (1.0 - p0) );
		for( int k = 0 ; k < samples ; k++ )
		{
			const double z = sd_b > 0.0 ? ((double)bc[k] - mu_b) / sd_b : 0.0;
			if( z > results.max_byte_z )
			{
				results.max_byte_z = z;
				results.byte_at = k;
			}
		}
	}

	if( pool_ok )
	{
		for( int i = 0 ; i < pool ; i++ )	// the pool: one encryption per member
		{
			ca_processing( ctx , update_progress( ++count , max_iteration ) );
			ca_gen_input( ctx );
			ca_encode( results.cipher , ctx , pwd );
			const size_t base = ((size_t)i * (num_bytes - SLIDE_WIN)) / pool;	// windows spread over the payload
			for( int k = 0 ; k < SLIDE_WIN ; k++ )
			{
				pwin[i][k] = ctx->text[base + k];
				cwin[i][k] = ctx->enc_text[base + k];
			}
		}

		for( int i = 0 ; i + 1 < pool ; i++ )	// pairwise search: gate then screen
			for( int j = i + 1 ; j < pool ; j++ )
				for( int c = 0 ; c < SLIDE_CANDIDATES ; c++ )
				{
					const int r = 1 + 2 * c;	// candidates 1, 3, .., 63 - never 0
					bool gate_ok = true;
					for( int k = 0 ; k < gate_bits && gate_ok ; k++ )
						gate_ok = (pwin[j][k] & 1) == (pwin[i][(k + r) % SLIDE_WIN] & 1);
					if( !gate_ok )
						continue;
					results.n_gate++;
					int m = 0;
					for( int k = 0 ; k < SLIDE_WIN ; k++ )
					{
						if( cwin[j][k] != cwin[i][(k + r) % SLIDE_WIN] )
							break;	// early exit - the screen is the discriminator
						m++;
					}
					if( m == SLIDE_WIN )
					{
						it_slid++;
						if( results.slid_j <= 0 )
						{
							results.slid_i = i;
							results.slid_j = j;
							results.slid_r = r;
						}
					}
				}
	}
	else
		results.n_skip++;

	const double mu = 2.0 * n_trials * samples * p0;
	const double sd = sqrt( mu * (1.0 - p0) );
	results.z_pool = sd > 0.0 ? ((double)n_match - mu) / sd : 0.0;
	results.rc = (results.z_pool < gate_rot &&it_wide == 0 && it_full == 0 && it_slid == 0);
	results.n_wide += it_wide;
	results.n_full += it_full;
	results.n_slid += it_slid;
	return results;
}
 //	-------------------------------------------------------------------------------------	API
/**
 * What: the battery entry point - one fresh password per pass, one eval per cipher per pass cycling the three profiles, the verdict wired through ca_end_eval, the report table appended once per run.
 * WHY: the battery dispatches here through the registration table; the wrapper owns the iteration budget, the fresh-password convention and the report - keeping them here keeps the eval purely a measurement.
 */
bool ca_eval_slide_rotational( struct ca_context *const ctx , const struct ca_params param )
{
	struct result results[] =
	{
		  { 0 , 0.0 , 0.0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , false }
		, { 1 , 0.0 , 0.0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , false }
		, { 2 , 0.0 , 0.0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , false }
	};
	bool ans = true;

	trace_header( ctx , param );

	uint16_t count = 0;
	while( ctx->keepon && count < ctx->num_tests * 40 )
	{
		uint64_t pwd[8];
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );  // Generate a new nonce for each run

		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			struct result result = { i , 0.0 , 0.0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , 0 , false };
			const struct result res = eval_slide_rotational( ctx , param , pwd , result );

			trace_fmt( " %s: z=%+.2f (max byte %+.2f at %d), rotB %u, rotB2 %u, wide %u, full %u, gate %u, slid %u"
				, cipher_names[i] , res.z_pool , res.max_byte_z , res.byte_at
				, res.n_rotb , res.n_rotb2 , res.n_wide , res.n_full , res.n_gate , res.n_slid );

			count += 1;
			ca_end_eval( i , ctx , res.rc );
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too

			//	Aggregate the results
			results[i].n_rotb += res.n_rotb;	// raw match counts - cumulative; the pooled z's numerator
			results[i].n_rotb2 += res.n_rotb2;
			results[i].n_skip += res.n_skip;	// skipped slide words - cumulative over iterations
			if( res.rc )	// maxima on PASS, localisation on FAIL - the ca_01 pattern
			{
				results[i].z_pool = max( results[i].z_pool , res.z_pool );
				results[i].max_byte_z = max( results[i].max_byte_z , res.max_byte_z );
				results[i].n_wide += res.n_wide;	// vanishing-null events: cumulative, the count IS the test
				results[i].n_full += res.n_full;
				results[i].n_gate += res.n_gate;
				results[i].n_slid += res.n_slid;
			}
			else
			{
				if( res.wide_at != 0 )	// first wide-event trial index - otherwise lost
					results[i].wide_at = res.wide_at;
				results[i].slid_i = res.slid_i;
				results[i].slid_j = res.slid_j;
				results[i].slid_r = res.slid_r;
			}
		}
	}

	FILE *const fd = fopen( CRYPTANALYSIS_REPORT_FILE , "a" );
	if( fd != NULL )
	{
		char tmp2[20] = { 0 };

		fprintf( fd , "------\n %-30.30s %14.14s | %10s | %10s | %10s | %10s | %10s | %10s | %20s | %13s\n"
			, ctx->label , ca_qty_size( ctx , tmp2 ) , "rotB" , "rotB2" , "wide" , "full" , "gate" , "slid" , "first slid(i , j , r)" , "Status" );
		fprintf( fd , " ----------------------------------------------|-%10s-|-%10s-|-%10s-|-%10s-|-%10s-|-%10s-|-%20s-|-%13s\n"
			, "----------" , "----------" , "----------" , "----------" , "----------" , "----------" , "--------------------" , "---------------" );
		for( int i = 0; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			ans &= results[i].rc;
			char trip[32] = { 0 };
			if( results[i].slid_j > 0 )
				sprintf( trip , "(%d,%d,%d)" , results[i].slid_i , results[i].slid_j , results[i].slid_r );
			else
				sprintf( trip , "-         " );
			fprintf( fd , " %45s | %10u | %10u | %10u | %10u | %10u | %10u | %20s | %-13s\n"
				, cipher_names[i] , results[i].n_rotb , results[i].n_rotb2
				, results[i].n_wide , results[i].n_full , results[i].n_gate
				, results[i].n_slid , trip , ca_passed( i , ctx ) ? "PASS" : "FAIL" );
		}
		fclose( fd );
	}
	return ans;
}
