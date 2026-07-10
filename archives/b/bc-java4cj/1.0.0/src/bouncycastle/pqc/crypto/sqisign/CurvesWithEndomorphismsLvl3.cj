// CurvesWithEndomorphismsLvl3.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.CurvesWithEndomorphismsLvl3
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math

class doc {

    static public func populate(dst: CurveWithEndomorphismRing, i: Int64) {
    let fp: Array<BigInt> = EndomorphismActionLvl3.CURVE_FP[i]
    let ibz: Array<Ibz> = EndomorphismActionLvl3.CURVE_IBZ[i]
    // Curve A, C
    urve A, C        Fp2.copy(dst.curve.A, new Fp2(new Fp(fp[0]), new Fp(fp[1])))
    Fp2.copy(dst.curve.C, new Fp2(new Fp(fp[2]), new Fp(fp[3])))
    // A24 (x, z)
    4 (x, z)        Fp2.copy(dst.curve.A24.x, new Fp2(new Fp(fp[4]), new Fp(fp[5])))
    Fp2.copy(dst.curve.A24.z, new Fp2(new Fp(fp[6]), new Fp(fp[7])))
    dst.curve.isA24ComputedAndNormalized = false
    // Tag with the lvl3 GF(p²) implementation so arithmetic-dispatching
    // helpers route through p_lvl3 = 65·2^376 − 1 rather than the lvl1
    // default. See EcCurve.field.
    patchingthe lvl1e.field.        dst.curve.field = org.bouncycastle.pqc.crypto.sqisign.GfFieldLvl3.INSTANCE
    // Even-torsion basis P, Q, PmQ
    P, Q, PmQ        setPoint(dst.basisEven.P,            fp[8], fp[9], fp[10], fp[11])
    setPoint(dst.basisEven.Q,            fp[12], fp[13], fp[14], fp[15])
    setPoint(dst.basisEven.PmQ,            fp[16], fp[17], fp[18], fp[19])
    // 6 × 2×2 action matrices.
    matrices.        setMatrix(dst.actionI,    ibz,  0)
    setMatrix(dst.actionJ,    ibz,  4)
    setMatrix(dst.actionK,    ibz,  8)
    setMatrix(dst.actionGen2, ibz, 12)
    setMatrix(dst.actionGen3, ibz, 16)
    setMatrix(dst.actionGen4, ibz, 20)
    }

    static public func setPoint(p: EcPoint, xRe: BigInt, xIm: BigInt, zRe: BigInt, zIm: BigInt) {
    Fp2.copy(p.x, new Fp2(new Fp(xRe), new Fp(xIm)))
    Fp2.copy(p.z, new Fp2(new Fp(zRe), new Fp(zIm)))
    }

    static public func setMatrix(dst: Array<Array<Ibz>>, src: Array<Ibz>, base: Int64) {
    Ibz.copy(dst[0][0], src[base + 0])
    Ibz.copy(dst[0][1], src[base + 1])
    Ibz.copy(dst[1][0], src[base + 2])
    Ibz.copy(dst[1][1], src[base + 3])
    }

}