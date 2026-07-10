// EcBasisLvl3.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.EcBasisLvl3
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math

class EcBasisLvl3 {

    static public func clearCofactorForMaximalEvenOrder(P: EcPoint, curve: EcCurve, f: Int64) {
    EcLadder.mul(field, P, P_COFACTOR_FOR_2F, P_COFACTOR_FOR_2F_BITLENGTH, P, curve)
    for (i in 0..PrecompLvl3.TORSION_EVEN_POWER - f) {
        EcArith.xDBL_A24(field, P, P, curve.A24, curve.isA24ComputedAndNormalized)
    }
    }

    static public func basisE02f(PQ2: EcBasis, curve: EcCurve, f: Int64) {
    if (Fp2.isZero(curve.A) == 0)        {
            throw new IllegalArgumentException("basisE02f requires A = 0") {
    }
    let P: EcPoint = new EcPoint(E0BasisLvl3.BASIS_E0_PX, Fp2.one())
    let Q: EcPoint = new EcPoint(E0BasisLvl3.BASIS_E0_QX, Fp2.one())
    for (i in 0..PrecompLvl3.TORSION_EVEN_POWER - f) {
        EcArith.xDBL_E0(field, P, P)
        EcArith.xDBL_E0(field, Q, Q)
    }
    EcPoint.copy(PQ2.P, P)
    EcPoint.copy(PQ2.Q, Q)
    EcBasisOps.differencePoint(field, PQ2.PmQ, P, Q, curve)
    }

    static public func toHint(PQ2: EcBasis, curve: EcCurve, f: Int64): Int64 {
    EcOps.normalizeCurveAndA24(field, curve)
    if (Fp2.isZero(curve.A) != 0)        {
            basisE02f(PQ2, curve, f) {
        ;
            return 0
    }
    let P: EcPoint = EcPoint()
    let Q: EcPoint = EcPoint()
    let hintA: Int64 = (if(field.fp2IsSquare(curve.A) != 0) { 1 } else { 0 })
    var hint: Int64
    if (hintA == 0)        {
            hint = EcBasisOps.findNaXCoord(field, P.x, curve, 1) {
    }
    else        {
            hint = EcBasisOps.findNqrFactor(field, P.x, curve, 1);
        }
    Fp2.setOne(P.z)
    field.fp2Add(Q.x, curve.A, P.x)
    field.fp2Neg(Q.x, Q.x)
    Fp2.setOne(Q.z)
    clearCofactorForMaximalEvenOrder(P, curve, f)
    clearCofactorForMaximalEvenOrder(Q, curve, f)
    EcBasisOps.differencePoint(field, PQ2.Q, P, Q, curve)
    EcPoint.copy(PQ2.P, P)
    EcPoint.copy(PQ2.PmQ, Q)
    return ((hint & 0x7F) << 1) | hintA
    }

    static public func fromHint(PQ2: EcBasis, curve: EcCurve, f: Int64, hint: Int64): Int64 {
    EcOps.normalizeCurveAndA24(field, curve)
    if (Fp2.isZero(curve.A) != 0)        {
            basisE02f(PQ2, curve, f) {
        ;
            return 1
    }
    let hintA: Int64 = hint & 1
    let hintP: Int64 = (hint >>> 1) & 0x7F
    let P: EcPoint = EcPoint()
    let Q: EcPoint = EcPoint()
    if (hintP == 0)        {
            if (hintA == 0)
            {
                EcBasisOps.findNaXCoord(field, P.x, curve, 128);
            }
            else
            {
                EcBasisOps.findNqrFactor(field, P.x, curve, 128) {
        ;
            }
    }
    else if (hintA == 0)        {
            field.fp2MulSmall(P.x, curve.A, hintP);
        }
    else        {
            Fp.setOne(P.x.re);
            Fp.setSmall(P.x.im, hintP);
            field.fp2Inv(P.x);
            field.fp2Mul(P.x, P.x, curve.A);
            field.fp2Neg(P.x, P.x);
        }
    Fp2.setOne(P.z)
    field.fp2Add(Q.x, curve.A, P.x)
    field.fp2Neg(Q.x, Q.x)
    Fp2.setOne(Q.z)
    clearCofactorForMaximalEvenOrder(P, curve, f)
    clearCofactorForMaximalEvenOrder(Q, curve, f)
    EcBasisOps.differencePoint(field, PQ2.Q, P, Q, curve)
    EcPoint.copy(PQ2.P, P)
    EcPoint.copy(PQ2.PmQ, Q)
    return 1
    }

}