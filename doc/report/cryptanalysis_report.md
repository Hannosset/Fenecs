 ------------------------------------------------------------------------------------------
 Mode      : cryptanalysis
 Run date  : 2026-12-30 20:41:53
 Version   : v2.5 - 2026-12
 Machine   : Intel64 Family 6 Model 42 Stepping 7, GenuineIntel / Windows_NT
 Compiler  : MSVC 1952
 ------------------------------------------------------------------------------------------
 **FENECS**
    diffusion 95 %, permutation = 65 %, feistel round within ]4; 12] on 32 Bytes (L+R)
 **FENECS_LIGHT**
    diffusion 95 %, permutation = 40 %, feistel round within ]4; 8] on 32 Bytes (L+R)
 **FENECS_RT**
    diffusion 50 %, permutation = 40 %, feistel round within ]4; 6] on 32 Bytes (L+R)
------
 Differential / avalanche            (4 - 4KB) |     max avg avl |        max SACz |       byte SACz |          max DP | Status         
 ----------------------------------------------|-----------------|-----------------|-----------------|-----------------|----------------
                                        FENECS |        0.499844 |          3.2041 |          4.4281 |          1.8113 | PASS
                                  FENECS_LIGHT |        0.499865 |          3.8891 |          3.5425 |          1.5596 | PASS
                                     FENECS_RT |        0.499887 |          3.4913 |          4.0738 |          1.3134 | PASS
------
 Impossible diff                     (4 - 4KB) |        never eq |       always eq |         z never |      max diag z | Status       
 ----------------------------------------------|-----------------|-----------------|-----------------|-----------------|---------------
                                        FENECS |            6088 |               0 |            0.93 |            7.01 | PASS         
                                  FENECS_LIGHT |            6136 |               0 |            1.55 |            6.01 | PASS         
                                     FENECS_RT |            6051 |               0 |           -0.72 |            6.01 | PASS         
------
 Truncated diff                      (4 - 4KB) |          z pool |      max byte z |      at byte |     wide events | Status       
 ----------------------------------------------|-----------------|-----------------|--------------|-----------------|---------------
                                        FENECS |           -0.48 |            5.49 |          168 |               0 | PASS         
                                  FENECS_LIGHT |            1.37 |            3.54 |          443 |               0 | PASS         
                                     FENECS_RT |           -1.36 |            3.90 |          243 |               0 | PASS         
------
 Rectangle                          (16 - 4KB) |          z pool |      max byte z |      at byte |     wide events |    always bytes | Status       
 ----------------------------------------------|-----------------|-----------------|--------------|-----------------|-----------------|---------------
                                        FENECS |           -1.42 |            3.72 |          244 |               0 |               0 | PASS         
                                  FENECS_LIGHT |            2.32 |            4.07 |          239 |               0 |               0 | PASS         
                                     FENECS_RT |           -2.28 |            4.07 |           25 |               0 |               0 | PASS         
------
 Linear                             (16 - 4KB) |        max corr |            gate |           above | Status         
 ----------------------------------------------|-----------------|-----------------|-----------------|----------------
                                        FENECS |        0.082031 |        0.087500 |               0 | PASS
                                  FENECS_LIGHT |        0.080078 |        0.087500 |               0 | PASS
                                     FENECS_RT |        0.082031 |        0.087500 |               0 | PASS
------
 Higher-order                       (32 - 4KB) |       z pool o1 |       z pool o2 |       z pool o3 |      max byte z |      wide/full0 | Status       
 ----------------------------------------------|-----------------|-----------------|-----------------|-----------------|-----------------|---------------
                                        FENECS |           -2.48 |            1.75 |           -3.01 |           11.16 |         0/0     | PASS         
                                  FENECS_LIGHT |           -1.77 |           -2.63 |            2.25 |           11.16 |         0/0     | PASS         
                                     FENECS_RT |            3.01 |            1.75 |            2.25 |           11.16 |         0/0     | PASS         
------
 Related key                         (4 - 4KB) |         avg avl |       max bit z |       at bit |           agg z | Status       
 ----------------------------------------------|-----------------|-----------------|--------------|-----------------|---------------
                                        FENECS |         0.49988 |            2.36 |           11 |            1.39 | PASS         
                                  FENECS_LIGHT |         0.49988 |            2.91 |            4 |            1.39 | PASS         
                                     FENECS_RT |         0.49983 |            2.46 |           31 |            1.99 | PASS         
------
 Meet-in-the-middle                  (8 - 4KB) |      z pool col |      z pool key |      max byte z |       wide/full | Status       
 ----------------------------------------------|-----------------|-----------------|-----------------|-----------------|---------------
                                        FENECS |           -1.15 |           -2.27 |            5.51 |         0/0     | PASS         
                                  FENECS_LIGHT |           -1.95 |            1.82 |            5.51 |         0/0     | PASS         
                                     FENECS_RT |           -1.24 |            2.38 |            5.51 |         0/0     | PASS         
------
 Integral                           (16 - 4KB) |       max set z |           agg z | max set z at pos/bit | Status       
 ----------------------------------------------|-----------------|-----------------|----------------------|----------------
                                        FENECS |          4.6250 |          4.7969 |       2730 /  2199 | PASS         
                                  FENECS_LIGHT |          4.8750 |          4.6949 |       2730 /  1057 | PASS         
                                     FENECS_RT |          4.7500 |          4.7459 |       1365 /  2164 | PASS         
------
 Division prop / cube attacks       (32 - 4KB) |   z pool |      max byte z |     zeros | wide/full |      aff |    const |     kinv | Status       
 ----------------------------------------------|----------|-----------------|- ---------|- ---------|----------|----------|----------|--------------
                                        FENECS |   -59.18 |   0.00 (     0) | 2494/ 7680 |    0/   0 |        0 |        0 |        0 | PASS         
                                  FENECS_LIGHT |   -59.17 |   0.00 (     0) | 2495/ 7680 |    0/   0 |        0 |        0 |        0 | PASS         
                                     FENECS_RT |   -58.50 |   0.00 (     0) | 2553/ 7680 |    0/   0 |        0 |        0 |        0 | PASS         
------
 Invariant subspace                 (32 - 4KB) |   ax inv |   pr inv |   invtot |  first sub |   first at | Status       
 ----------------------------------------------|----------|----------|----------|-  ---------|-  ---------|--------------
                                        FENECS |        0 |        0 |        0 |         -1 |         -1 | PASS         
                                  FENECS_LIGHT |        0 |        0 |        0 |         -1 |         -1 | PASS         
                                     FENECS_RT |        0 |        0 |        0 |         -1 |         -1 | PASS         
------
 Slide and rotational               (32 - 4KB) |       rotB |      rotB2 |       wide |       full |       gate |       slid | first slid(i , j , r) |        Status
 ----------------------------------------------|------------|------------|------------|------------|------------|------------|----------------------|----------------
                                        FENECS |      16305 |      16277 |          0 |          0 |          0 |          0 |           -          | PASS         
                                  FENECS_LIGHT |      16352 |      16410 |          0 |          0 |          0 |          0 |           -          | PASS         
                                     FENECS_RT |      16081 |      16430 |          0 |          0 |          0 |          0 |           -          | PASS         
------
 Algebraic / SAT-SMT                (32 - 4KB) |      measured degree bucket 0..7 |     linear |      zeroz |            first hit |        Status
 ----------------------------------------------|----------------------------------|------------|------------|----------------------|----------------
                                        FENECS |     { 0, 0, 0, 0, 0, 0, 0, 225 } |          0 |       2.05 |           -          | PASS         
                                  FENECS_LIGHT |     { 0, 0, 0, 0, 0, 0, 0, 191 } |          0 |       2.05 |           -          | PASS         
                                     FENECS_RT |     { 0, 0, 0, 0, 0, 0, 0, 168 } |          0 |       2.86 |           -          | PASS         
------
 Mask recovery                      (32 - 4KB) |        max corr |            gate |           above |         recover |      mask (a/b) |          hold z | Status         
 ----------------------------------------------|-----------------|-----------------|-----------------|-----------------|-----------------|-----------------|----------------
                                        FENECS |        0.079102 |        0.087500 |               0 |               0 |               - |          2.0000 | PASS
                                  FENECS_LIGHT |        0.083008 |        0.087500 |               0 |               0 |               - |          2.1875 | PASS
                                     FENECS_RT |        0.079102 |        0.087500 |               0 |               0 |               - |          3.4375 | PASS
------
 Diff. fault analysis (DFA)         (16 - 1KB) |          z pool |      max byte z |       insens |         full |         wide |         tail |           kr |        kfree |     insens @ |      kfree @ | Status       
 ----------------------------------------------|-----------------|-----------------|--------------|--------------|--------------|--------------|--------------|--------------|--------------|--------------|------------
                                        FENECS |            1.83 |            4.43 |            0 |            0 |            0 |            0 |            0 |            0 |           -1 |           -1 | PASS
                                  FENECS_LIGHT |            2.93 |            4.43 |            0 |            0 |            0 |            0 |            0 |            0 |           -1 |           -1 | PASS
                                     FENECS_RT |            2.24 |            4.07 |            0 |            0 |            0 |            0 |            0 |            0 |           -1 |           -1 | PASS
------
 Timing                             (16 - 4KB) |       key z* |          sign* |        UNB z |       data z |         slow |        repro |          mu us | Status       
 ----------------------------------------------|--------------|----------------|--------------|--------------|--------------|--------------|----------------|------------
                                        FENECS |        -2.55 |      2.411e-02 |         0.76 |         1.87 |           74 |            0 |        1510.35 | PASS
                                  FENECS_LIGHT |        -2.25 |      2.327e-01 |        -0.55 |         2.33 |           90 |            1 |        1113.07 | PASS
                                     FENECS_RT |         1.76 |      4.027e-03 |         0.43 |        -3.26 |           48 |            0 |         908.88 | PASS
 * KT columns are DISPLAY (per-iteration key-pair atypicality; the work factor is key-dependent BY DESIGN) - the key-check verdict is UNB: pooled cross-iteration unbiasedness.
 *   Leak model: work-class ~log2(M) bits per observation, non-directional under UNB - see suite CAVEATS
 *INTERPRETATION (what the counts mean for the security of the data and the password):
 * - Timing is message- and key-dependent BY DESIGN: the derived work profile (swap, permutation and feistel-loop counts) is visible to a clock observer.
 *   The profile is derived FROM the password, never recoverable back INTO it - a timing observation reveals work done, not key material.
 * - The UNBIASED verdict certifies the profile carries no steering direction: no class of keys is cheaper than another, so the clock cannot guide a key search.
 * - Slow/replay counts mark messages that are deterministically slower - a property of the per-message derivation, published as a measured class, not an attack surface.
 * - Standing caveat: "inconsequential" holds while the work profile is SEPARABLE (fixed per key, leak one-shot and bounded). The pending interaction check verifies this;
 *   if the profile proves message x key joint, the leak becomes cumulative and this verdict reopens.
------
 DPA / CPA                           (8 - 4KB) |        cpa z |        hyp @ |       ctrl z |       ctrl @ |        flags |          rep |          mu us | Status       
 ----------------------------------------------|--------------|--------------|--------------|--------------|--------------|--------------|----------------|------------
                                        FENECS |        -3.82 |           -1 |        -3.81 |           -1 |            0 |            1 |           9.91 | PASS
                                  FENECS_LIGHT |        -4.03 |           -1 |        -3.81 |           -1 |            0 |            1 |           9.91 | PASS
                                     FENECS_RT |        -3.71 |           -1 |        -3.86 |           -1 |            0 |            1 |           9.91 | PASS
------
 TVLA                                (4 - 4KB) |  iters | fl F0 | fl F1 | fl 01 |  fl C |  worst t | Summary (why)                             
 ----------------------------------------------|--------|-------|-------|-------|-------|----------|-------------------------------------------
                                        FENECS |      4 |     0 |     0 |     0 |     0 |    -2.01 | N.A. (no class separation this run, 4 iters)
                                  FENECS_LIGHT |      4 |     0 |     0 |     0 |     0 |     1.57 | N.A. (no class separation this run, 4 iters)
                                     FENECS_RT |      4 |     0 |     0 |     0 |     0 |     1.57 | N.A. (no class separation this run, 4 iters)
------
 Hamming                             (8 - 4KB) |  iters |  fl T |  fl C | fl ctl |  worst z |    mu us | Status (why)                              
 ----------------------------------------------|--------|-------|-------|-------|----------|----------|-------------------------------------------
                                        FENECS |      8 |     0 |     0 |     0 |    -2.05 |     9.91 | PASS (no weight dependence (8 iters))
                                  FENECS_LIGHT |      8 |     0 |     0 |     0 |    -2.13 |     9.95 | PASS (no weight dependence (8 iters))
                                     FENECS_RT |      8 |     0 |     0 |     0 |    -1.99 |     9.91 | PASS (no weight dependence (8 iters))
------
 Differential-linear                (16 - 4KB) |          z-pool |      z max byte |         mask at |             ran | Status         
 ----------------------------------------------|-----------------|-----------------|-----------------|-----------------|----------------
                                        FENECS |        2.971680 |        4.441514 |             179 |             YES | PASS
                                  FENECS_LIGHT |        2.910156 |        4.529903 |              48 |             YES | PASS
                                     FENECS_RT |        3.457031 |        4.574097 |             230 |             YES | PASS
 ------------------------------------------------------------------------------------------
 Completion date  : 2026-12-31 01:57:17
