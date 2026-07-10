// GfFieldLvl1.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.GfFieldLvl1
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math

class GfFieldLvl1 {

    public func fp2EncodedBytes(): Int64 {
    return Fp2Lvl1.ENCODED_BYTES
    }

    public func fpIsSquare(a: Fp): Int64 {
    return FpLvl1.isSquare(a)
    }

    public func fpAdd(out: Fp, a: Fp, b: Fp) {
    FpLvl1.append(out, a, b)
    }

    public func fpSub(out: Fp, a: Fp, b: Fp) {
    FpLvl1.sub(out, a, b)
    }

    public func fpNeg(out: Fp, a: Fp) {
    FpLvl1.neg(out, a)
    }

    public func fpDiv3(out: Fp, a: Fp) {
    FpLvl1.div3(out, a)
    }

    public func fp2IsSquare(a: Fp2): Int64 {
    return Fp2Lvl1.isSquare(a)
    }

    public func fp2Add(x: Fp2, y: Fp2, z: Fp2) {
    Fp2Lvl1.append(x, y, z)
    }

    public func fp2AddOne(x: Fp2, y: Fp2) {
    Fp2Lvl1.addOne(x, y)
    }

    public func fp2Sub(x: Fp2, y: Fp2, z: Fp2) {
    Fp2Lvl1.sub(x, y, z)
    }

    public func fp2Neg(x: Fp2, y: Fp2) {
    Fp2Lvl1.neg(x, y)
    }

    public func fp2Mul(x: Fp2, y: Fp2, z: Fp2) {
    Fp2Lvl1.mul(x, y, z)
    }

    public func fp2MulSmall(x: Fp2, y: Fp2, n: Int64) {
    Fp2Lvl1.mulSmall(x, y, n)
    }

    public func fp2Sqr(x: Fp2, y: Fp2) {
    Fp2Lvl1.sqr(x, y)
    }

    public func fp2Inv(x: Fp2) {
    Fp2Lvl1.inv(x)
    }

    public func fp2Half(x: Fp2, y: Fp2) {
    Fp2Lvl1.half(x, y)
    }

    public func fp2Sqrt(a: Fp2) {
    Fp2Lvl1.sqrt(a)
    }

    public func fp2SqrtVerify(a: Fp2): Int64 {
    return Fp2Lvl1.sqrtVerify(a)
    }

    public func fp2PowVartime(out: Fp2, x: Fp2, exp: BigInt) {
    Fp2Lvl1.powVartime(out, x, exp)
    }

    public func fp2BatchedInv(x: Array<Fp2>, len: Int64) {
    Fp2Lvl1.batchedInv(x, len)
    }

    public func fp2Encode(dst: Array<Int8>, off: Int64, a: Fp2) {
    Fp2Lvl1.encode(dst, off, a)
    }

    public func fp2Decode(d: Fp2, src: Array<Int8>, off: Int64): Int64 {
    return Fp2Lvl1.decode(d, src, off)
    }

}