// HarakaSBase.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.sphincsplus.HarakaSBase
// 模块: bouncycastle::pqc::legacy::sphincsplus

use bouncycastle::util::Arrays

class HarakaSBase {

    public func reset() {
    off = 0
    Arrays.clear(buffer)
    }

    public func brRangeDec32Le(input: Array<Int8>, output: Array<Int64>, inputPos: Int64) {
    var tmp: Int64
    for (i in 0..output.size) {
        tmp = inputPos + (i << 2)
        output[i] = (input[tmp] & 0xFF) | ((input[tmp + 1] << 8) & 0xFF00) | (((int)input[tmp + 2] << 16) & 0xFF0000) | ((int)input[tmp + 3] << 24)
    }
    }

    public func interleaveConstant(output: Array<Int64>, input: Array<Int8>, startPos: Int64) {
    let tmp_32_constant: Array<Int64> = Array<Int64>(16)
    var i: Int64
    brRangeDec32Le(input, tmp_32_constant, startPos)
    while (i < 4) {
        brAesCt64InterleaveIn(output, i, tmp_32_constant, i << 2)
        ++i
    }
    brAesCt64Ortho(output)
    }

    public func interleaveConstant32(output: Array<Int64>, input: Array<Int8>, startPos: Int64) {
    for (i in 0..4) {
        output[i << 1] = brDec32Le(input, startPos + (i << 2))
        output[(i << 1) + 1] = brDec32Le(input, startPos + (i << 2) + 16)
    }
    brAesCtOrtho(output)
    }

    public func brDec32Le(input: Array<Int8>, startPos: Int64): Int64 {
    return (input[startPos] & 0xFF) | ((input[startPos + 1] << 8) & 0xFF00) | (((int)input[startPos + 2] << 16) & 0xFF0000) | ((int)input[startPos + 3] << 24)
    }

    public func haraka512Perm(output: Array<Int8>) {
    let w: Array<Int64> = Array<Int64>(16)
    let q: Array<Int64> = Array<Int64>(8)
    var tmp_q: Int64
    int i, j
    brRangeDec32Le(buffer, w, 0)
    while (i < 4) {
        brAesCt64InterleaveIn(q, i, w, i << 2)
        ++i
    }
    brAesCt64Ortho(q)
    while (i < 5) {
        while (j < 2) {
            brAesCt64BitsliceSbox(q)
            shiftRows(q)
            mixColumns(q)
            addRoundKey(q, haraka512_rc[(i << 1) + j])
            ++j
        }
        while (j < 8) {
            tmp_q = q[j]
            q[j] = (tmp_q & 0x0001000100010001L) << 5 |                    (tmp_q & 0x0002000200020002L) << 12 |                    (tmp_q & 0x0004000400040004L) >>> 1 |                    (tmp_q & 0x0008000800080008L) << 6 |                    (tmp_q & 0x0020002000200020L) << 9 |                    (tmp_q & 0x0040004000400040L) >>> 4 |                    (tmp_q & 0x0080008000800080L) << 3 |                    (tmp_q & 0x2100210021002100L) >>> 5 |                    (tmp_q & 0x0210021002100210L) << 2 |                    (tmp_q & 0x0800080008000800L) << 4 |                    (tmp_q & 0x1000100010001000L) >>> 12 |                    (tmp_q & 0x4000400040004000L) >>> 10 |                    (tmp_q & 0x8400840084008400L) >>> 3
            j++
        }
        ++i
    }
    brAesCt64Ortho(q)
    while (i < 4) {
        brAesCt64InterleaveOut(w, q, i)
        i++
    }
    while (i < 16) {
        while (j < 4) {
            output[(i << 2) + j] = (byte)((w[i] >>> (j << 3)) & 0xFF)
            ++j
        }
        ++i
    }
    }

    public func haraka256Perm(output: Array<Int8>) {
    let q: Array<Int64> = Array<Int64>(8)
    int tmp_q, i, j
    interleaveConstant32(q, buffer, 0)
    while (i < 5) {
        while (j < 2) {
            brAesCtBitsliceSbox(q)
            shiftRows32(q)
            mixColumns32(q)
            addRoundKey32(q, haraka256_rc[(i << 1) + j])
            ++j
        }
        while (j < 8) {
            tmp_q = q[j]
            q[j] = (tmp_q & 0x81818181) |                    (tmp_q & 0x02020202) << 1 |                    (tmp_q & 0x04040404) << 2 |                    (tmp_q & 0x08080808) << 3 |                    (tmp_q & 0x10101010) >>> 3 |                    (tmp_q & 0x20202020) >>> 2 |                    (tmp_q & 0x40404040) >>> 1
            j++
        }
        ++i
    }
    brAesCtOrtho(q)
    while (i < 4) {
        brEnc32Le(output, q[i << 1], i << 2)
        brEnc32Le(output, q[(i << 1) + 1], (i << 2) + 16)
        i++
    }
    }

    public func brEnc32Le(dst: Array<Int8>, x: Int64, startPos: Int64) {
    for (i in 0..4) {
        dst[startPos + i] = (byte)(x >> (i << 3))
    }
    }

    public func brAesCt64InterleaveIn(q: Array<Int64>, qPos: Int64, w: Array<Int64>, startPos: Int64) {
    long x0, x1, x2, x3
    x0 = w[startPos] & 0x00000000FFFFFFFFL
    x1 = w[startPos + 1] & 0x00000000FFFFFFFFL
    x2 = w[startPos + 2] & 0x00000000FFFFFFFFL
    x3 = w[startPos + 3] & 0x00000000FFFFFFFFL
    x0 |= x0 << 16
    x1 |= x1 << 16
    x2 |= x2 << 16
    x3 |= x3 << 16
    x0 &= 0x0000FFFF0000FFFFL
    x1 &= 0x0000FFFF0000FFFFL
    x2 &= 0x0000FFFF0000FFFFL
    x3 &= 0x0000FFFF0000FFFFL
    x0 |= x0 << 8
    x1 |= x1 << 8
    x2 |= x2 << 8
    x3 |= x3 << 8
    x0 &= 0x00FF00FF00FF00FFL
    x1 &= 0x00FF00FF00FF00FFL
    x2 &= 0x00FF00FF00FF00FFL
    x3 &= 0x00FF00FF00FF00FFL
    q[qPos] = x0 | (x2 << 8)
    q[qPos + 4] = x1 | (x3 << 8)
    }

    static public func brAesCtBitsliceSbox(q: Array<Int64>) {
    // * This S-box implementation is a straightforward translation of
         * the circuit described by Boyar and Peralta in "A new
         * combinational logic minimization technique with applications
         * to cryptology" (https://eprint.iacr.org/2009/191.pdf).
         *
         * Note that variables x* (input) and s* (output) are numbered
         * in "reverse" order (x0 is the high bit, x7 is the low bit).
    // int x0, x1, x2, x3, x4, x5, x6, x7;
    int y1, y2, y3, y4, y5, y6, y7, y8, y9
    int y10, y11, y12, y13, y14, y15, y16, y17, y18, y19
    int y20, y21
    int z0, z1, z2, z3, z4, z5, z6, z7, z8, z9
    int z10, z11, z12, z13, z14, z15, z16, z17
    int t0, t1, t2, t3, t4, t5, t6, t7, t8, t9
    int t10, t11, t12, t13, t14, t15, t16, t17, t18, t19
    int t20, t21, t22, t23, t24, t25, t26, t27, t28, t29
    int t30, t31, t32, t33, t34, t35, t36, t37, t38, t39
    int t40, t41, t42, t43, t44, t45, t46, t47, t48, t49
    int t50, t51, t52, t53, t54, t55, t56, t57, t58, t59
    int t60, t61, t62, t63, t64, t65, t66, t67
    int s0, s1, s2, s3, s4, s5, s6, s7
    x0 = q[7]
    x1 = q[6]
    x2 = q[5]
    x3 = q[4]
    x4 = q[3]
    x5 = q[2]
    x6 = q[1]
    x7 = q[0]
    // * Top linear transformation.
    // y14 = x3 ^ x5;
    y13 = x0 ^ x6
    y9 = x0 ^ x3
    y8 = x0 ^ x5
    t0 = x1 ^ x2
    y1 = t0 ^ x7
    y4 = y1 ^ x3
    y12 = y13 ^ y14
    y2 = y1 ^ x0
    y5 = y1 ^ x6
    y3 = y5 ^ y8
    t1 = x4 ^ y12
    y15 = t1 ^ x5
    y20 = t1 ^ x1
    y6 = y15 ^ x7
    y10 = y15 ^ t0
    y11 = y20 ^ y9
    y7 = x7 ^ y11
    y17 = y10 ^ y11
    y19 = y10 ^ y8
    y16 = t0 ^ y11
    y21 = y13 ^ y16
    y18 = x0 ^ y16
    // * Non-linear section.
    // t2 = y12 & y15;
    t3 = y3 & y6
    t4 = t3 ^ t2
    t5 = y4 & x7
    t6 = t5 ^ t2
    t7 = y13 & y16
    t8 = y5 & y1
    t9 = t8 ^ t7
    t10 = y2 & y7
    t11 = t10 ^ t7
    t12 = y9 & y11
    t13 = y14 & y17
    t14 = t13 ^ t12
    t15 = y8 & y10
    t16 = t15 ^ t12
    t17 = t4 ^ t14
    t18 = t6 ^ t16
    t19 = t9 ^ t14
    t20 = t11 ^ t16
    t21 = t17 ^ y20
    t22 = t18 ^ y19
    t23 = t19 ^ y21
    t24 = t20 ^ y18
    t25 = t21 ^ t22
    t26 = t21 & t23
    t27 = t24 ^ t26
    t28 = t25 & t27
    t29 = t28 ^ t22
    t30 = t23 ^ t24
    t31 = t22 ^ t26
    t32 = t31 & t30
    t33 = t32 ^ t24
    t34 = t23 ^ t33
    t35 = t27 ^ t33
    t36 = t24 & t35
    t37 = t36 ^ t34
    t38 = t27 ^ t36
    t39 = t29 & t38
    t40 = t25 ^ t39
    t41 = t40 ^ t37
    t42 = t29 ^ t33
    t43 = t29 ^ t40
    t44 = t33 ^ t37
    t45 = t42 ^ t41
    z0 = t44 & y15
    z1 = t37 & y6
    z2 = t33 & x7
    z3 = t43 & y16
    z4 = t40 & y1
    z5 = t29 & y7
    z6 = t42 & y11
    z7 = t45 & y17
    z8 = t41 & y10
    z9 = t44 & y12
    z10 = t37 & y3
    z11 = t33 & y4
    z12 = t43 & y13
    z13 = t40 & y5
    z14 = t29 & y2
    z15 = t42 & y9
    z16 = t45 & y14
    z17 = t41 & y8
    // * Bottom linear transformation.
    // t46 = z15 ^ z16;
    t47 = z10 ^ z11
    t48 = z5 ^ z13
    t49 = z9 ^ z10
    t50 = z2 ^ z12
    t51 = z2 ^ z5
    t52 = z7 ^ z8
    t53 = z0 ^ z3
    t54 = z6 ^ z7
    t55 = z16 ^ z17
    t56 = z12 ^ t48
    t57 = t50 ^ t53
    t58 = z4 ^ t46
    t59 = z3 ^ t54
    t60 = t46 ^ t57
    t61 = z14 ^ t57
    t62 = t52 ^ t58
    t63 = t49 ^ t58
    t64 = z4 ^ t59
    t65 = t61 ^ t62
    t66 = z1 ^ t63
    s0 = t59 ^ t63
    s6 = t56 ^ ~t62
    s7 = t48 ^ ~t60
    t67 = t64 ^ t65
    s3 = t53 ^ t66
    s4 = t51 ^ t66
    s5 = t47 ^ t65
    s1 = t64 ^ ~s3
    s2 = t55 ^ ~t67
    q[7] = s0
    q[6] = s1
    q[5] = s2
    q[4] = s3
    q[3] = s4
    q[2] = s5
    q[1] = s6
    q[0] = s7
    }

    public func shiftRows32(q: Array<Int64>) {
    var x: Int64
    for (i in 0..8) {
        x = q[i]
        q[i] = (x & 0x000000FF)                | ((x & 0x0000FC00) >>> 2) | ((x & 0x00000300) << 6)                | ((x & 0x00F00000) >>> 4) | ((x & 0x000F0000) << 4)                | ((x & 0xC0000000) >>> 6) | ((x & 0x3F000000) << 2)
    }
    }

    public func mixColumns32(q: Array<Int64>) {
    int q0, q1, q2, q3, q4, q5, q6, q7
    int r0, r1, r2, r3, r4, r5, r6, r7
    q0 = q[0]
    q1 = q[1]
    q2 = q[2]
    q3 = q[3]
    q4 = q[4]
    q5 = q[5]
    q6 = q[6]
    q7 = q[7]
    r0 = (q0 >>> 8) | (q0 << 24)
    r1 = (q1 >>> 8) | (q1 << 24)
    r2 = (q2 >>> 8) | (q2 << 24)
    r3 = (q3 >>> 8) | (q3 << 24)
    r4 = (q4 >>> 8) | (q4 << 24)
    r5 = (q5 >>> 8) | (q5 << 24)
    r6 = (q6 >>> 8) | (q6 << 24)
    r7 = (q7 >>> 8) | (q7 << 24)
    q[0] = q7 ^ r7 ^ r0 ^ rotr16(q0 ^ r0)
    q[1] = q0 ^ r0 ^ q7 ^ r7 ^ r1 ^ rotr16(q1 ^ r1)
    q[2] = q1 ^ r1 ^ r2 ^ rotr16(q2 ^ r2)
    q[3] = q2 ^ r2 ^ q7 ^ r7 ^ r3 ^ rotr16(q3 ^ r3)
    q[4] = q3 ^ r3 ^ q7 ^ r7 ^ r4 ^ rotr16(q4 ^ r4)
    q[5] = q4 ^ r4 ^ r5 ^ rotr16(q5 ^ r5)
    q[6] = q5 ^ r5 ^ r6 ^ rotr16(q6 ^ r6)
    q[7] = q6 ^ r6 ^ r7 ^ rotr16(q7 ^ r7)
    }

    public func addRoundKey32(q: Array<Int64>, sk: Array<Int64>) {
    q[0] ^= sk[0]
    q[1] ^= sk[1]
    q[2] ^= sk[2]
    q[3] ^= sk[3]
    q[4] ^= sk[4]
    q[5] ^= sk[5]
    q[6] ^= sk[6]
    q[7] ^= sk[7]
    }

    public func rotr16(x: Int64): Int64 {
    return (x << 16) | (x >>> 16)
    }

    public func brAesCt64Ortho(q: Array<Int64>) {
    Swapn(q, 1, 0, 1)
    Swapn(q, 1, 2, 3)
    Swapn(q, 1, 4, 5)
    Swapn(q, 1, 6, 7)
    Swapn(q, 2, 0, 2)
    Swapn(q, 2, 1, 3)
    Swapn(q, 2, 4, 6)
    Swapn(q, 2, 5, 7)
    Swapn(q, 4, 0, 4)
    Swapn(q, 4, 1, 5)
    Swapn(q, 4, 2, 6)
    Swapn(q, 4, 3, 7)
    }

    public func brAesCtOrtho(q: Array<Int64>) {
    Swapn32(q, 1, 0, 1)
    Swapn32(q, 1, 2, 3)
    Swapn32(q, 1, 4, 5)
    Swapn32(q, 1, 6, 7)
    Swapn32(q, 2, 0, 2)
    Swapn32(q, 2, 1, 3)
    Swapn32(q, 2, 4, 6)
    Swapn32(q, 2, 5, 7)
    Swapn32(q, 4, 0, 4)
    Swapn32(q, 4, 1, 5)
    Swapn32(q, 4, 2, 6)
    Swapn32(q, 4, 3, 7)
    }

    public func Swapn32(q: Array<Int64>, s: Int64, pos1: Int64, pos2: Int64) {
    let cl: Int64 = 0, ch = 0
    match (s) {
        case 1 =>
        cl = 0x55555555;
            ch = 0xAAAAAAAA
        case 2 =>
        cl = 0x33333333;
            ch = 0xCCCCCCCC
        case 4 =>
        cl = 0x0F0F0F0F;
            ch = 0xF0F0F0F0
    }
    let a: Int64 = q[pos1], b = q[pos2]
    q[pos1] = (a & cl) | ((b & cl) << s)
    q[pos2] = ((a & ch) >>> s) | (b & ch)
    }

    public func Swapn(q: Array<Int64>, s: Int64, pos1: Int64, pos2: Int64) {
    let cl: Int64 = 0, ch = 0
    match (s) {
        case 1 =>
        cl = 0x5555555555555555L;
            ch = 0xAAAAAAAAAAAAAAAAL
        case 2 =>
        cl = 0x3333333333333333L;
            ch = 0xCCCCCCCCCCCCCCCCL
        case 4 =>
        cl = 0x0F0F0F0F0F0F0F0FL;
            ch = 0xF0F0F0F0F0F0F0F0L
    }
    let a: Int64 = q[pos1], b = q[pos2]
    q[pos1] = (a & cl) | ((b & cl) << s)
    q[pos2] = ((a & ch) >>> s) | (b & ch)
    }

    public func brAesCt64BitsliceSbox(q: Array<Int64>) {
    // * This S-box implementation is a straightforward translation of
         * the circuit described by Boyar and Peralta in "A new
         * combinational logic minimization technique with applications
         * to cryptology" (https://eprint.iacr.org/2009/191.pdf).
         *
         * Note that variables x* (input) and s* (output) are numbered
         * in "reverse" order (x0 is the high bit, x7 is the low bit).
    // long x0, x1, x2, x3, x4, x5, x6, x7;
    long y1, y2, y3, y4, y5, y6, y7, y8, y9
    long y10, y11, y12, y13, y14, y15, y16, y17, y18, y19
    long y20, y21
    long z0, z1, z2, z3, z4, z5, z6, z7, z8, z9
    long z10, z11, z12, z13, z14, z15, z16, z17
    long t0, t1, t2, t3, t4, t5, t6, t7, t8, t9
    long t10, t11, t12, t13, t14, t15, t16, t17, t18, t19
    long t20, t21, t22, t23, t24, t25, t26, t27, t28, t29
    long t30, t31, t32, t33, t34, t35, t36, t37, t38, t39
    long t40, t41, t42, t43, t44, t45, t46, t47, t48, t49
    long t50, t51, t52, t53, t54, t55, t56, t57, t58, t59
    long t60, t61, t62, t63, t64, t65, t66, t67
    long s0, s1, s2, s3, s4, s5, s6, s7
    x0 = q[7]
    x1 = q[6]
    x2 = q[5]
    x3 = q[4]
    x4 = q[3]
    x5 = q[2]
    x6 = q[1]
    x7 = q[0]
    // * Top linear transformation.
    // y14 = x3 ^ x5;
    y13 = x0 ^ x6
    y9 = x0 ^ x3
    y8 = x0 ^ x5
    t0 = x1 ^ x2
    y1 = t0 ^ x7
    y4 = y1 ^ x3
    y12 = y13 ^ y14
    y2 = y1 ^ x0
    y5 = y1 ^ x6
    y3 = y5 ^ y8
    t1 = x4 ^ y12
    y15 = t1 ^ x5
    y20 = t1 ^ x1
    y6 = y15 ^ x7
    y10 = y15 ^ t0
    y11 = y20 ^ y9
    y7 = x7 ^ y11
    y17 = y10 ^ y11
    y19 = y10 ^ y8
    y16 = t0 ^ y11
    y21 = y13 ^ y16
    y18 = x0 ^ y16
    // * Non-linear section.
    // t2 = y12 & y15;
    t3 = y3 & y6
    t4 = t3 ^ t2
    t5 = y4 & x7
    t6 = t5 ^ t2
    t7 = y13 & y16
    t8 = y5 & y1
    t9 = t8 ^ t7
    t10 = y2 & y7
    t11 = t10 ^ t7
    t12 = y9 & y11
    t13 = y14 & y17
    t14 = t13 ^ t12
    t15 = y8 & y10
    t16 = t15 ^ t12
    t17 = t4 ^ t14
    t18 = t6 ^ t16
    t19 = t9 ^ t14
    t20 = t11 ^ t16
    t21 = t17 ^ y20
    t22 = t18 ^ y19
    t23 = t19 ^ y21
    t24 = t20 ^ y18
    t25 = t21 ^ t22
    t26 = t21 & t23
    t27 = t24 ^ t26
    t28 = t25 & t27
    t29 = t28 ^ t22
    t30 = t23 ^ t24
    t31 = t22 ^ t26
    t32 = t31 & t30
    t33 = t32 ^ t24
    t34 = t23 ^ t33
    t35 = t27 ^ t33
    t36 = t24 & t35
    t37 = t36 ^ t34
    t38 = t27 ^ t36
    t39 = t29 & t38
    t40 = t25 ^ t39
    t41 = t40 ^ t37
    t42 = t29 ^ t33
    t43 = t29 ^ t40
    t44 = t33 ^ t37
    t45 = t42 ^ t41
    z0 = t44 & y15
    z1 = t37 & y6
    z2 = t33 & x7
    z3 = t43 & y16
    z4 = t40 & y1
    z5 = t29 & y7
    z6 = t42 & y11
    z7 = t45 & y17
    z8 = t41 & y10
    z9 = t44 & y12
    z10 = t37 & y3
    z11 = t33 & y4
    z12 = t43 & y13
    z13 = t40 & y5
    z14 = t29 & y2
    z15 = t42 & y9
    z16 = t45 & y14
    z17 = t41 & y8
    // * Bottom linear transformation.
    // t46 = z15 ^ z16;
    t47 = z10 ^ z11
    t48 = z5 ^ z13
    t49 = z9 ^ z10
    t50 = z2 ^ z12
    t51 = z2 ^ z5
    t52 = z7 ^ z8
    t53 = z0 ^ z3
    t54 = z6 ^ z7
    t55 = z16 ^ z17
    t56 = z12 ^ t48
    t57 = t50 ^ t53
    t58 = z4 ^ t46
    t59 = z3 ^ t54
    t60 = t46 ^ t57
    t61 = z14 ^ t57
    t62 = t52 ^ t58
    t63 = t49 ^ t58
    t64 = z4 ^ t59
    t65 = t61 ^ t62
    t66 = z1 ^ t63
    s0 = t59 ^ t63
    s6 = t56 ^ ~t62
    s7 = t48 ^ ~t60
    t67 = t64 ^ t65
    s3 = t53 ^ t66
    s4 = t51 ^ t66
    s5 = t47 ^ t65
    s1 = t64 ^ ~s3
    s2 = t55 ^ ~t67
    q[7] = s0
    q[6] = s1
    q[5] = s2
    q[4] = s3
    q[3] = s4
    q[2] = s5
    q[1] = s6
    q[0] = s7
    }

    public func shiftRows(q: Array<Int64>) {
    var x: Int64
    for (i in 0..q.size) {
        x = q[i]
        q[i] = (x & 0x000000000000FFFFL)                | ((x & 0x00000000FFF00000L) >>> 4)                | ((x & 0x00000000000F0000L) << 12)                | ((x & 0x0000FF0000000000L) >>> 8)                | ((x & 0x000000FF00000000L) << 8)                | ((x & 0xF000000000000000L) >>> 12)                | ((x & 0x0FFF000000000000L) << 4)
    }
    }

    public func mixColumns(q: Array<Int64>) {
    long q0, q1, q2, q3, q4, q5, q6, q7
    long r0, r1, r2, r3, r4, r5, r6, r7
    q0 = q[0]
    q1 = q[1]
    q2 = q[2]
    q3 = q[3]
    q4 = q[4]
    q5 = q[5]
    q6 = q[6]
    q7 = q[7]
    r0 = (q0 >>> 16) | (q0 << 48)
    r1 = (q1 >>> 16) | (q1 << 48)
    r2 = (q2 >>> 16) | (q2 << 48)
    r3 = (q3 >>> 16) | (q3 << 48)
    r4 = (q4 >>> 16) | (q4 << 48)
    r5 = (q5 >>> 16) | (q5 << 48)
    r6 = (q6 >>> 16) | (q6 << 48)
    r7 = (q7 >>> 16) | (q7 << 48)
    q[0] = q7 ^ r7 ^ r0 ^ rotr32(q0 ^ r0)
    q[1] = q0 ^ r0 ^ q7 ^ r7 ^ r1 ^ rotr32(q1 ^ r1)
    q[2] = q1 ^ r1 ^ r2 ^ rotr32(q2 ^ r2)
    q[3] = q2 ^ r2 ^ q7 ^ r7 ^ r3 ^ rotr32(q3 ^ r3)
    q[4] = q3 ^ r3 ^ q7 ^ r7 ^ r4 ^ rotr32(q4 ^ r4)
    q[5] = q4 ^ r4 ^ r5 ^ rotr32(q5 ^ r5)
    q[6] = q5 ^ r5 ^ r6 ^ rotr32(q6 ^ r6)
    q[7] = q6 ^ r6 ^ r7 ^ rotr32(q7 ^ r7)
    }

    public func rotr32(x: Int64): Int64 {
    return (x << 32) | (x >>> 32)
    }

    public func addRoundKey(q: Array<Int64>, sk: Array<Int64>) {
    q[0] ^= sk[0]
    q[1] ^= sk[1]
    q[2] ^= sk[2]
    q[3] ^= sk[3]
    q[4] ^= sk[4]
    q[5] ^= sk[5]
    q[6] ^= sk[6]
    q[7] ^= sk[7]
    }

    public func brAesCt64InterleaveOut(w: Array<Int64>, q: Array<Int64>, pos: Int64) {
    long x0, x1, x2, x3
    x0 = q[pos] & 0x00FF00FF00FF00FFL
    x1 = q[pos + 4] & 0x00FF00FF00FF00FFL
    x2 = (q[pos] >>> 8) & 0x00FF00FF00FF00FFL
    x3 = (q[pos + 4] >>> 8) & 0x00FF00FF00FF00FFL
    x0 |= (x0 >>> 8)
    x1 |= (x1 >>> 8)
    x2 |= (x2 >>> 8)
    x3 |= (x3 >>> 8)
    x0 &= 0x0000FFFF0000FFFFL
    x1 &= 0x0000FFFF0000FFFFL
    x2 &= 0x0000FFFF0000FFFFL
    x3 &= 0x0000FFFF0000FFFFL
    pos <<= 2
    w[pos] = (int)(x0 | (x0 >>> 16))
    w[pos + 1] = (int)(x1 | (x1 >>> 16))
    w[pos + 2] = (int)(x2 | (x2 >>> 16))
    w[pos + 3] = (int)(x3 | (x3 >>> 16))
    }

    static public func xor(x: Array<Int8>, xOff: Int64, y: Array<Int8>, yOff: Int64, z: Array<Int8>, zOff: Int64, zLen: Int64) {
    for (i in 0..zLen) {
        z[zOff + i] = (byte)(x[xOff + i] ^ y[yOff + i])
    }
    }

}