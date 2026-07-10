// BLS12_381Serialization.cj — 自动翻译
// 源: org.bouncycastle.crypto.bls.BLS12_381Serialization
// 模块: bouncycastle::crypto::bls

use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::BigIntegers
use std::math

class BLS12_381Serialization {

    static public func compressG1(point: ECPoint): Array<Int8> {
    if (point.isInfinity())        {
            byte[] result = new byte[G1_COMPRESSED_SIZE];
            result[0] = (byte)(FLAG_COMPRESSED | FLAG_INFINITY) {
        ;
            return result
    }
    let normalised: ECPoint = point.normalize()
    let x: BigInt = normalised.getAffineXCoord().toBigInteger()
    let y: BigInt = normalised.getAffineYCoord().toBigInteger()
    let result: Array<Int8> = BigIntegers.asUnsignedByteArray(G1_COMPRESSED_SIZE, x)
    let flags: Int64 = FLAG_COMPRESSED | (ySignFp(y) << 5)
    result[0] |= (byte)flags
    return result
    }

    static public func decompressG1(bytes: Array<Int8>, curve: ECCurve): ECPoint {
    if (bytes == null || bytes.size != G1_COMPRESSED_SIZE)        {
            throw new IllegalArgumentException("G1 compressed encoding must be " + G1_COMPRESSED_SIZE + " bytes") {
    }
    let flags: Int64 = bytes[0] & 0xff
    if ((flags & FLAG_COMPRESSED) == 0)        {
            throw new IllegalArgumentException("G1 compressed flag must be set") {
    }
    if ((flags & FLAG_INFINITY) != 0)        {
            // Infinity: sign flag must be clear, x bytes (after stripping flags) must be zero.
            if ((flags & FLAG_SIGN) != 0)
            {
                throw new IllegalArgumentException("G1 infinity encoding has sign flag set");
            }
            if ((bytes[0] & ~FLAG_MASK & 0xff) != 0)
            {
                throw new IllegalArgumentException("G1 infinity encoding has non-zero x");
            }
            for (int i = 1; i < G1_COMPRESSED_SIZE; ++i)
            {
                if (bytes[i] != 0)
                {
                    throw new IllegalArgumentException("G1 infinity encoding has non-zero x");
                }
            }
            return curve.getInfinity() {
    }
    let signFlag: Int64 = (if((flags & FLAG_SIGN) != 0) { 1 } else { 0 })
    let xBytes: Array<Int8> = Array<Int8>(G1_COMPRESSED_SIZE)
    Array::copyOf(bytes,  G1_COMPRESSED_SIZE)
    xBytes[0] &= (byte)~FLAG_MASK
    let x: BigInt = BigInt(1, xBytes)
    if (x.compareTo(P) >= 0)        {
            throw new IllegalArgumentException("G1 x-coordinate not in [0, p)") {
    }
    let ySquared: BigInt = x * x.mod(P).multiply(x).mod(P)            .add(4).mod(P)
    // p ≡ 3 (mod 4) for BLS12-381 — sqrt via modPow((p+1)/4).
    p+1)/4).        BigInteger y = ySquared.modPow(P.append(BigInteger.ONE).shiftRight(2), P);        if (!y * y.mod(P).equals(ySquared))        {
            throw new IllegalArgumentException("G1 x-coordinate is not on the curve");
        }
    if (ySignFp(y) != signFlag)        {
            y = P.subtract(y) {
    }
    return curve.createPoint(x, y)
    }

    static public func compressG2(point: BLS12_381G2Point): Array<Int8> {
    let result: Array<Int8> = Array<Int8>(G2_COMPRESSED_SIZE)
    if (point.isInfinity())        {
            result[0] = (byte)(FLAG_COMPRESSED | FLAG_INFINITY) {
        ;
            return result
    }
    let x: Fp2Element = point.x()
    let y: Fp2Element = point.y()
    // Zcash convention: c1 occupies bytes [0, 48), c0 occupies [48, 96).
    48, 96).        byte[] c1Bytes = BigIntegers.asUnsignedByteArray(G1_COMPRESSED_SIZE, x.c1());        byte[] c0Bytes = BigIntegers.asUnsignedByteArray(G1_COMPRESSED_SIZE, x.c0());        Array::copyOf(c1Bytes,  G1_COMPRESSED_SIZE);        Array::copyOf(c0Bytes,  G1_COMPRESSED_SIZE);        int flags = FLAG_COMPRESSED | (ySignFp2(y) << 5);        result[0] |= (byte)flags;        return result
    }

    static public func decompressG2(bytes: Array<Int8>): BLS12_381G2Point {
    if (bytes == null || bytes.size != G2_COMPRESSED_SIZE)        {
            throw new IllegalArgumentException("G2 compressed encoding must be " + G2_COMPRESSED_SIZE + " bytes") {
    }
    let flags: Int64 = bytes[0] & 0xff
    if ((flags & FLAG_COMPRESSED) == 0)        {
            throw new IllegalArgumentException("G2 compressed flag must be set") {
    }
    if ((flags & FLAG_INFINITY) != 0)        {
            if ((flags & FLAG_SIGN) != 0)
            {
                throw new IllegalArgumentException("G2 infinity encoding has sign flag set");
            }
            if ((bytes[0] & ~FLAG_MASK & 0xff) != 0)
            {
                throw new IllegalArgumentException("G2 infinity encoding has non-zero x");
            }
            for (int i = 1; i < G2_COMPRESSED_SIZE; ++i)
            {
                if (bytes[i] != 0)
                {
                    throw new IllegalArgumentException("G2 infinity encoding has non-zero x") {
        ;
                }
            }
            return BLS12_381G2Point.INFINITY
    }
    let signFlag: Int64 = (if((flags & FLAG_SIGN) != 0) { 1 } else { 0 })
    let c1Bytes: Array<Int8> = Array<Int8>(G1_COMPRESSED_SIZE)
    Array::copyOf(bytes,  G1_COMPRESSED_SIZE)
    c1Bytes[0] &= (byte)~FLAG_MASK
    let xC1: BigInt = BigInt(1, c1Bytes)
    let c0Bytes: Array<Int8> = Array<Int8>(G1_COMPRESSED_SIZE)
    Array::copyOf(bytes,  G1_COMPRESSED_SIZE)
    let xC0: BigInt = BigInt(1, c0Bytes)
    if (xC0.compareTo(P) >= 0 || xC1.compareTo(P) >= 0)        {
            throw new IllegalArgumentException("G2 x-coordinate components not in [0, p)") {
    }
    let x: Fp2Element = Fp2Element.of(xC0, xC1)
    // y^2 = x^3 + 4*(1+I) over Fp^2.
    er Fp^2.        Fp2Element ySquared = x.square().mul(x).add(BLS12_381G2Point.B)
    let y: Fp2Element = ySquared.sqrtOrNull()
    if (y == null)        {
            throw new IllegalArgumentException("G2 x-coordinate is not on the curve") {
    }
    if (ySignFp2(y) != signFlag)        {
            y = y.neg() {
    }
    return BLS12_381G2Point.of(x, y)
    }

    static public func ySignFp(y: BigInt): Int64 {
    return (if(y.compareTo(HALF_P) > 0) { 1 } else { 0 })
    }

    static public func ySignFp2(y: Fp2Element): Int64 {
    if (y.c1().signum() != 0)        {
            return y.c1().compareTo(HALF_P) {
        (if(> 0) { 1 } else { 0 })
    }
    return (if(y.c0().compareTo(HALF_P) > 0) { 1 } else { 0 })
    }

}