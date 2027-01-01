/**
 *  PROJECT Shangri-La Network
 *    @file ca_11_invariant_subspace.c
 *   @brief Invariant-subspace screen (linear-structure screen).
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
 * What: per position, one fresh base plaintext; the active byte runs through all 256 values (the Lambda set),
 *   the set is encrypted under one key, and each sampled ciphertext byte is projected onto 14 fixed subspaces of GF(2)^8 - the eight coordinate axes (k = 1) and the six adjacent pairs (k = 2). 
 *		A projection constant across all 256 members is recorded as an occurrence, tallied per subspace.
 *
 * SIGNAL (honest scope): k output bits that never change while the active byte sweeps its whole range - those bits ignore the active byte entirely, 
 *		the gross missing-diffusion signature. This is NOT the classical invariant-subspace property (coset -> coset with a varying projection): 
 *		that case produces a varying projection and is invisible to this screen. 
 *		The suite is the cheap end of the linear-structure ladder, not a general subspace search.
 *
 * WHY: a fully diffusing cipher gives every output bit a detectable dependence on every input byte; 
 *		an output bit that ignores one input byte's whole range is the structural signature of a missing diffusion step or a degenerate round - 
 *		and it is the one linear weakness the differential and integral batteries can average away, since they score aggregate balance over random bases rather than per-byte constancy. 
 *		Any occurrence is a measurement, never a fault.
 *
 * NULL: for a random permutation, the probability that a fixed k-bit projection stays constant across all 256 members is 2^{-255k} - 2^{-255} at k = 1, 2^{-510} at k = 2. 
 *		Expected occurrences over any conceivable budget are zero: the count IS the test, no z-gate is meaningful at this null, and none is computed.
 *
 * COST: positions x 256 encryptions per cipher per iteration - one sweep scores all 14 subspaces at once (same cost class as the integral suite, ca_09; the two share the Lambda-set idiom).
 *
 * CAVEATS: the 14 subspaces are fixed and not exhaustive (a general subspace search is exponential and out of budget). 
 *		The screen is per-byte: it does not see structure spanning across bytes. A pair (k = 2) occurrence is strictly stronger than an axis: 
 *		both bits of the pair must be constant - one constant axis with a varying partner does NOT fire the pair (verified); the axis tally identifies the root. 
 *		Constancy is measured under this iteration's key and base plaintext; it is per-(key, base), not a universal property.
 */

#define INV_SUBSPACES		14	//8 axes <e_i> (k=1) + 6 adjacent pairs (k=2)
#define INV_LAMBDA			256	//one full byte sweep per position
#define MAX_INV_SAMPLES		512	//sampled-byte cap; the plan can reach 1024 at the <= 1 KB tier

 /**
  * the 14 fixed masks: axes first (k=1), then adjacent pairs (k=2). Index s < 8 -> axis e_s; s >= 8 -> pair
  * <e_{s-8}, e_{s-7}>.
  */
static const uint8_t INV_MASKS[INV_SUBSPACES] =
{
	0x01 , 0x02 , 0x04 , 0x08 , 0x10 , 0x20 , 0x40 , 0x80 ,
	0x03 , 0x06 , 0x0C , 0x18 , 0x30 , 0x60
};

//	-------------------------------------------------------------------------------------	TYPES
struct result
{
	int cipher;							//cipher index - the report keys its section by it
	uint32_t n_inv[INV_SUBSPACES];		//per-subspace occurrence count over all positions
	uint32_t n_ax;						//occurrences on axes (k = 1)
	uint32_t n_pr;						//occurrences on pairs (k = 2), includes degenerate axis roots
	uint32_t n_inv_total;				//total occurrences - the per-iteration verdict reads it
	int flag_pos;						//ciphertext byte offset of the first occurrence
	int flag_sub;						//subspace index of the first occurrence
	bool rc;							//per-iteration verdict
};

//	-------------------------------------------------------------------------------------	LOCAL INLINE
/**
 * What: prints the one-line experiment description - budget, subspaces, null.
 * WHY: tells the log's readers what test produced the lines below, with which budget and under which null, so the numbers can be interpreted later without reading the source.
 */
static inline void trace_header( struct ca_context *const ctx , const struct ca_params param )
{
	char tmp[20] = { 0 };
	format_size( ctx->num_bytes , tmp , sizeof( tmp ) );
	trace_fmt( ": Data %s, %d positions x 256 (Lambda), 14 subspaces (8 axes k=1, 6 pairs k=2), %d sampled bytes\n"
		, tmp , (int)param.positions , param.samples > MAX_INV_SAMPLES ? MAX_INV_SAMPLES : (int)param.samples );
	trace_fmt( "  - Null: a fixed k-bit projection constant across all 256 members has p = 2^{-255k}" );
	trace_fmt( " (2^{-255} at k=1, 2^{-510} at k=2) - the count IS the test; no z-gate.\n" );
	trace_fmt( "  Signal: k output bits ignoring the active byte's whole range (missing diffusion).\n" );
	trace_fmt( "  NOT the coset->coset property: a varying projection over an invariant coset is\n" );
	trace_fmt( "  invisible here. Subspaces fixed, not exhaustive; per-byte only.\n\n" );
}

//	-------------------------------------------------------------------------------------	LOCAL FUNCTIONS
/**
 * What: the suite body - per position, one fresh base plaintext; 
 *	the 256-member Lambda set is encrypted once per member and every member's sampled bytes are projected onto all 14 subspaces; projections constant across the whole set are harvested into the tallies.
 * WHY: the sweep answers the suite's question - did any output bit ignore the active byte's whole range; the tallies are what the verdict and the report are made of.
 */
static struct result eval_invariant_subspace( struct ca_context *const ctx , const struct ca_params param , const uint64_t pwd[8] , struct result results )
{
	const char *const max_iteration = init_progress( (size_t)param.positions * INV_LAMBDA );
	size_t count = 0;

	/**
	 * static buffers, no dynamic allocation: the harness-fault path (out of memory) cannot occur, so no fault signal and no skipped ca_end_eval
	 */
	static uint8_t first[INV_SUBSPACES][MAX_INV_SAMPLES];	//first masked value per (subspace, byte)
	static bool ok[INV_SUBSPACES][MAX_INV_SAMPLES];			//still-constant flag per (subspace, byte)
	static uint8_t samp[MAX_INV_SAMPLES];					//one member's sampled ciphertext bytes

	for( size_t p = 0 ; p < param.positions ; p++ )
	{
		const size_t pos = (p * ctx->num_bytes) / param.positions;

		/*
		 * What: fresh base plaintext for this position's Lambda set.
		 * WHY: each set must probe an independent spot - a base reused across positions would tie the sets together,
		 *   and one peculiarity of that single base would be counted by every position.
		 */
		ca_gen_input( ctx );
		if( pos >= ctx->num_bytes )
			continue;
		const uint8_t saved = ctx->text[pos];

		/*
		 * What: resets the constancy tracking to the unknown state.
		 * WHY: the sweep below fills them; leftovers from the previous position would score this position's members against a stale first value.
		 */
		memset( first , 0 , sizeof( first ) );
		memset( ok , 1 , sizeof( ok ) );

		/*
		 * What: the Lambda set - the active byte runs through all 256 values, each member encrypted once and its sampled bytes projected onto all 14 subspaces, on the fly.
		 * WHY: one sweep answers the constancy question for every subspace at once - encrypting per subspace would cost 14x and measure the same 256 ciphertexts 14 times.
		 */
		for( int m = 0 ; m < INV_LAMBDA ; m++ )
		{
			ca_processing( ctx , update_progress( ++count , max_iteration ) );
			ctx->text[pos] = (uint8_t)m;
			ca_encode( results.cipher , ctx , pwd );
			pick_sampled( ctx , ctx->enc_text , samp , param.samples );

			for( int j = 0 ; j < param.samples ; j++ )
			{
				const uint8_t x = samp[j];
				for( int s = 0 ; s < INV_SUBSPACES ; s++ )
				{
					const uint8_t v = x & INV_MASKS[s];
					if( m == 0 )
						first[s][j] = v;
					else if( v != first[s][j] )
						ok[s][j] = false;
				}
			}
		}
		ctx->text[pos] = saved;		// restore the swept byte

		/*
		 * What: harvests the constant projections into the occurrence tallies.
		 * WHY: the tallies answer whether any output bit ignored the active byte's whole range; without the harvest the sweep's answer dies in the flags.
		 */
		for( int s = 0 ; s < INV_SUBSPACES ; s++ )
			for( int j = 0 ; j < param.samples ; j++ )
				if( ok[s][j] )
				{
					results.n_inv[s]++;
					if( s < 8 )
						results.n_ax++;
					else
						results.n_pr++;
					results.n_inv_total++;
					if( results.flag_pos < 0 )
					{
						results.flag_pos = (int)(((size_t)j * ctx->num_bytes) / param.samples);
						results.flag_sub = s;
					}
				}
	}

	/*
	 * What: the per-iteration verdict - any constant projection fails it.
	 * WHY: the null (2^{-255k}) makes expected occurrences zero over any budget, so an occurrence is structure, 
	 *		and the verdict must say so - the framework counts it as a measurement, not a fault.
	 */
	results.rc = (results.n_inv_total == 0);
	return results;
}

//	-------------------------------------------------------------------------------------	API
/**
 * What: runs the invariant-subspace screen for all three ciphers - fresh key material per iteration, one eval per cipher, verdicts via ca_end_eval, cross-iteration tallies folded into the report.
 * WHY: the iteration proportion against _ci_lower is the suite's verdict; a single occurrence must not abort the run, 
 *		and the report exists to show, across all iterations, whether any cipher ignores an input byte's whole range at a named byte and subspace.
 */
bool ca_eval_invariant_subspace( struct ca_context *const ctx , const struct ca_params param )
{
	static struct result results[] =
	{
		  { 0 , { 0 } , 0 , 0 , 0 , -1 , -1 , false }
		, { 1 , { 0 } , 0 , 0 , 0 , -1 , -1 , false }
		, { 2 , { 0 } , 0 , 0 , 0 , -1 , -1 , false }
	};
	bool ans = true;

	trace_header( ctx , param );

	while( ctx->keepon )		// one eval per cipher per pass - the keepon budget governs
	{
		uint64_t pwd[8];
		fill_random( (uint8_t *)&pwd[0] , sizeof( pwd ) );			// new key material per iteration

		for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
		{
			// fresh result per iteration - no stale maxima (house rule)
			struct result r = { i , { 0 } , 0 , 0 , 0 , -1 , -1 , false };
			const struct result res = eval_invariant_subspace( ctx , param , pwd , r );

			trace_fmt( " %s: constProj=%u (ax %u, pr %u)" , cipher_names[i] , res.n_inv_total , res.n_ax , res.n_pr );

			ca_end_eval( i , ctx , res.rc );
			ans &= res.rc;		//	run-level verdict: a FAIL here must fail di_main's rc too

			/**
			 * on FAIL, the occurrence map: which subspaces fired and where - the candidate list for a manual linear-structure follow-up
			 */
			if( !res.rc )
			{
				trace_fmt( "  occurrence map:" );
				for( int s = 0 ; s < INV_SUBSPACES ; s++ )
					if( res.n_inv[s] > 0 )
						trace_fmt( " 0x%02X(k=%d):%u" , INV_MASKS[s] , s < 8 ? 1 : 2 , res.n_inv[s] );
				trace_fmt( "  first: mask 0x%02X at byte offset %d\n" , INV_MASKS[res.flag_sub] , res.flag_pos );
			}

			/*
			 * What: folds the iteration into cipher i's accumulators.
			 * WHY: the report covers all iterations, not one - the fold is what makes the tallies the run's record rather than the last iteration's.
			 */
			results[i].n_inv_total += res.n_inv_total;
			results[i].n_ax += res.n_ax;
			results[i].n_pr += res.n_pr;
			for( int s = 0 ; s < INV_SUBSPACES ; s++ )
				results[i].n_inv[s] += res.n_inv[s];
			if( results[i].flag_pos < 0 && res.flag_pos >= 0 )
			{
				results[i].flag_pos = res.flag_pos;
				results[i].flag_sub = res.flag_sub;
			}
		}
	}

	// report table, mirroring the division-property/integral blocks
	{
		FILE *f = fopen( CRYPTANALYSIS_REPORT_FILE , "a" );
		if( f != NULL )
		{
			char tmp2[20] = { 0 };

			fprintf( f , "------\n %-30.30s %14.14s | %8s | %8s | %8s | %10s | %10s | %-13s\n"
				, ctx->label , ca_qty_size( ctx , tmp2 ) , "ax inv" , "pr inv" , "invtot" , "first sub" , "first at" , "Status" );
			fprintf( f , " ----------------------------------------------|-%8s-|-%8s-|-%8s-|-%10s-|-%10s-|-%-13s\n"
				, "--------" , "--------" , "--------" , "--------" , "--------" , "-------------" );

			for( int i = 0 ; i < sizeof( results ) / sizeof( results[0] ) ; i++ )
			{
				fprintf( f , " %45.45s | %8u | %8u | %8u | %10d | %10d | %-13.13s\n"
					, cipher_names[i] , results[i].n_ax , results[i].n_pr , results[i].n_inv_total
					, results[i].flag_sub , results[i].flag_pos
					, ca_passed( i , ctx ) ? "PASS" : "**FAIL" );
			}
			fclose( f );
		}
	}
	return ans;
}
