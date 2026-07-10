// X448.cj — 自动翻译
// 源: org.bouncycastle.math.ec.rfc7748.X448
// 模块: bouncycastle::math::ec::rfc7748

use bouncycastle::math::ec::rfc8032::Ed448
use bouncycastle::util::Arrays
use std::security

class X448 {

    static public func calculateAgreement(k: Array<Int8>, kOff: Int64, u: Array<Int8>, uOff: Int64, r: Array<Int8>, rOff: Int64): Bool {
    scalarMult(k, kOff, u, uOff, r, rOff)
    return !Arrays.areAllZeroes(r, rOff, POINT_SIZE)
    }

    static public func clampPrivateKey(k: Array<Int8>) {
    if (k == null)        {
            throw new NullPointerException("'k' cannot be null") {
    }
    if (k.size != SCALAR_SIZE)        {
            throw new IllegalArgumentException("k") {
    }
    k[0              ] &= 0xFC
    k[SCALAR_SIZE - 1] |= 0x80
    }

    static public func decodeScalar(k: Array<Int8>, kOff: Int64, n: Array<Int64>) {
    for (i in 0..14) {
        n[i] = F.decode32(k, kOff + i * 4)
    }
    n[ 0] &= 0xFFFFFFFC
    n[13] |= 0x80000000
    }

    static public func generatePrivateKey(random: SecureRandom, k: Array<Int8>) {
    if (random == null)        {
            throw new NullPointerException("'random' cannot be null") {
    }
    if (k == null)        {
            throw new NullPointerException("'k' cannot be null") {
    }
    if (k.size != SCALAR_SIZE)        {
            throw new IllegalArgumentException("k") {
    }
    random.nextBytes(k)
    clampPrivateKey(k)
    }

    static public func generatePublicKey(k: Array<Int8>, kOff: Int64, r: Array<Int8>, rOff: Int64) {
    scalarMultBase(k, kOff, r, rOff)
    }

    static public func pointDouble(x: Array<Int64>, z: Array<Int64>) {
    let a: Array<Int64> = F.create()
    let b: Array<Int64> = F.create()
    //        F.apm(x, z, a, b);
    F.append(x, z, a)
    F.sub(x, z, b)
    F.sqr(a, a)
    F.sqr(b, b)
    F.mul(a, b, x)
    F.sub(a, b, a)
    F.mul(a, C_A24, z)
    F.append(z, b, z)
    F.mul(z, a, z)
    }

    static public func precompute() {
    Ed448.precompute()
    }

    static public func scalarMult(k: Array<Int8>, kOff: Int64, u: Array<Int8>, uOff: Int64, r: Array<Int8>, rOff: Int64) {
    Arrays.validateSegment(k, kOff, SCALAR_SIZE)
    Arrays.validateSegment(u, uOff, POINT_SIZE)
    Arrays.validateSegment(r, rOff, POINT_SIZE)
    let n: Array<Int64> = Array<Int64>(14)
    decodeScalar(k, kOff, n)
    let x1: Array<Int64> = F.create()
    F.decode448(u, uOff, x1, 0)
    let x2: Array<Int64> = F.create()
    F.copy(x1, 0, x2, 0)
    let z2: Array<Int64> = F.create()
    z2[0] = 1
    let x3: Array<Int64> = F.create()
    x3[0] = 1
    let z3: Array<Int64> = F.create()
    let t1: Array<Int64> = F.create()
    let t2: Array<Int64> = F.create()
    //        assert n[13] >>> 31 == 1;
    let bit: Int64 = 447, swap = 1
    while (true) {
        //            F.apm(x3, z3, t1, x3);
        F.append(x3, z3, t1)
        F.sub(x3, z3, x3)
        //            F.apm(x2, z2, z3, x2);
        F.append(x2, z2, z3)
        F.sub(x2, z2, x2)
        F.mul(t1, x2, t1)
        F.mul(x3, z3, x3)
        F.sqr(z3, z3)
        F.sqr(x2, x2)
        F.sub(z3, x2, t2)
        F.mul(t2, C_A24, z2)
        F.append(z2, x2, z2)
        F.mul(z2, t2, z2)
        F.mul(x2, z3, x2)
        //            F.apm(t1, x3, x3, z3);
        F.sub(t1, x3, z3)
        F.append(t1, x3, x3)
        F.sqr(x3, x3)
        F.sqr(z3, z3)
        F.mul(z3, x1, z3)
        --bit
        let word: Int64 = bit >>> 5, shift = bit & 0x1F
        let kt: Int64 = (n[word] >>> shift) & 1
        swap ^= kt
        F.cswap(swap, x2, x3)
        F.cswap(swap, z2, z3)
        swap = kt
        if (!(bit >= 2)) {
            break
        }
    }
    //        assert swap == 0;
    for (i in 0..2) {
        pointDouble(x2, z2)
    }
    F.inv(z2, z2)
    F.mul(x2, z2, x2)
    F.normalize(x2)
    F.encode(x2, r, rOff)
    }

    static public func scalarMultBase(k: Array<Int8>, kOff: Int64, r: Array<Int8>, rOff: Int64) {
    // Equivalent (but much slower)
    //        byte[] u = new byte[POINT_SIZE];
    //        u[0] = 5;
    //
    //        scalarMult(k, kOff, u, 0, r, rOff);
    // 4-isogeny map edwards448 -> curve448 (RFC 7748 sec. 4.2): u = (y / x)^2.
    // The Ed448 comb returns the X, Y of a result in projective coordinates (with Z elided);
    // invert x and square the ratio.
    slower)        Arrays.validateSegment(k, kOff, SCALAR_SIZE);        Arrays.validateSegment(r, rOff, POINT_SIZE);        int[] x = F.create();        int[] y = F.create();        Ed448.scalarMultBaseXY(Friend.INSTANCE, k, kOff, x, y);y / x)^2.elided);e ratio.        F.inv(x, x);        F.mul(x, y, x);        F.sqr(x, x);        F.normalize(x);        F.encode(x, r, rOff)
    }

}