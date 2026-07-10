// EcBasisLvl1.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.EcBasisLvl1
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math

class can {

    static public func clearCofactorForMaximalEvenOrder(P: EcPoint, curve: EcCurve, f: Int64) {
    // Clear the odd cofactor (= 5 for lvl1).
    // Clear the higher even part down to 2^f.
    r lvl1).        EcLadder.mul(P, P_COFACTOR_FOR_2F, P_COFACTOR_FOR_2F_BITLENGTH, P, curve); to 2^f.        for (int i = 0
    i < PrecompLvl1.TORSION_EVEN_POWER - f
    i++)        {
            EcArith.xDBL_A24(P, P, curve.A24, curve.isA24ComputedAndNormalized);
        }
    }

    static public func basisE02f(PQ2: EcBasis, curve: EcCurve, f: Int64) {
    if (Fp2.isZero(curve.A) == 0)        {
            throw new IllegalArgumentException("basisE02f requires A = 0") {
    }
    let P: EcPoint = new EcPoint(E0BasisLvl1.BASIS_E0_PX, Fp2.one())
    let Q: EcPoint = new EcPoint(E0BasisLvl1.BASIS_E0_QX, Fp2.one())
    for (i in 0..PrecompLvl1.TORSION_EVEN_POWER - f) {
        EcArith.xDBL_E0(P, P)
        EcArith.xDBL_E0(Q, Q)
    }
    EcPoint.copy(PQ2.P, P)
    EcPoint.copy(PQ2.Q, Q)
    EcBasisOps.differencePoint(PQ2.PmQ, P, Q, curve)
    }

    static public func toHint(PQ2: EcBasis, curve: EcCurve, f: Int64): Int64 {
    EcOps.normalizeCurveAndA24(curve)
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
            hint = EcBasisOps.findNaXCoord(P.x, curve, 1) {
    }
    else        {
            hint = EcBasisOps.findNqrFactor(P.x, curve, 1);
        }
    Fp2.setOne(P.z)
    // Q.x = -(A + P.x).
    A + P.x).        field.fp2Add(Q.x, curve.A, P.x);        field.fp2Neg(Q.x, Q.x);        Fp2.setOne(Q.z);        clearCofactorForMaximalEvenOrder(P, curve, f);        clearCofactorForMaximalEvenOrder(Q, curve, f);        EcBasisOps.differencePoint(PQ2.Q, P, Q, curve);        EcPoint.copy(PQ2.P, P);        EcPoint.copy(PQ2.PmQ, Q);        return ((hint & 0x7F) << 1) | hintA
    }

    static public func fromHint(PQ2: EcBasis, curve: EcCurve, f: Int64, hint: Int64): Int64 {
    EcOps.normalizeCurveAndA24(curve)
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
            // Fallback when the original toHint overflowed past 128 attempts.
            if (hintA == 0)
            {
                EcBasisOps.findNaXCoord(P.x, curve, 128);
            }
            else
            {
                EcBasisOps.findNqrFactor(P.x, curve, 128) {
        ;
            }
    }
    else if (hintA == 0)        {
            // x(P) = hintP · A
            field.fp2MulSmall(P.x, curve.A, hintP);
        }
    else        {
            // x(P) = -A / (1 + i·hintP)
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
    EcBasisOps.differencePoint(PQ2.Q, P, Q, curve)
    EcPoint.copy(PQ2.P, P)
    EcPoint.copy(PQ2.PmQ, Q)
    return 1
    }

    static public func onePlusIB(b: Int64): Fp2 {
    let z: Fp2 = Fp2.one()
    Fp.setSmall(z.im, b)
    return z
    }

}