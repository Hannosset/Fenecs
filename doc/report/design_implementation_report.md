 ------------------------------------------------------------------------------------------
 Mode      : design / implementation
 Run date  : 2026-12-30 15:44:54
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
 Header tampering     |      #bits | Status         
 ---------------------|------------|----------------
               FENECS |          0 | PASS
         FENECS_LIGHT |          0 | PASS
            FENECS_RT |          0 | PASS
------
 Message tampering    |      #bits | Status         
 ---------------------|------------|----------------
               FENECS |          0 | PASS
         FENECS_LIGHT |          0 | PASS
            FENECS_RT |          0 | PASS
------
 Size tolerance       |    nominal |     1 byte |    2 . FBB | Status         
 ---------------------|------------|------------|------------|-----------
               FENECS |      V     |      V     |      V     | PASS
         FENECS_LIGHT |      V     |      V     |      V     | PASS
            FENECS_RT |      V     |      V     |      V     | PASS
------
 All repeat           | Status         
 ---------------------|----------------
               FENECS | PASS
         FENECS_LIGHT | PASS
            FENECS_RT | PASS
------
 All repeat period 2  | Status         
 ---------------------|----------------
               FENECS | PASS
         FENECS_LIGHT | PASS
            FENECS_RT | PASS
------
 All repeat period 3  | Status         
 ---------------------|----------------
               FENECS | PASS
         FENECS_LIGHT | PASS
            FENECS_RT | PASS
------
 All repeat period 5  | Status         
 ---------------------|----------------
               FENECS | PASS
         FENECS_LIGHT | PASS
            FENECS_RT | PASS
------
 Low entropy          | Status         
 ----------------------------------------------|----------------
               FENECS | PASS
         FENECS_LIGHT | PASS
            FENECS_RT | PASS
------
 Key dependence       |        same pwd |        diff pwd | Status         
 ---------------------|-----------------|-----------------|----------------
               FENECS |  Different |   Different | PASS
         FENECS_LIGHT |  Different |   Different | PASS
            FENECS_RT |  Different |   Different | PASS
------
 Avalanche            |   flip 1st |  flip last | Status         
 ---------------------|------------|------------|----------------
               FENECS |          0 |          0 | PASS
         FENECS_LIGHT |          0 |          0 | PASS
            FENECS_RT |          0 |          0 | PASS
 ------------------------------------------------------------------------------------------
 Completion date  : 2026-12-30 15:56:32
