// EcOps.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.EcOps
// 模块: bouncycastle::pqc::crypto::sqisign

class EcOps {

    static public func pointInit(P: EcPoint) {
    Fp2.setOne(P.x)
    Fp2.setZero(P.z)
    }

    static public func curveInit(E: EcCurve) {
    Fp2.setZero(E.A)
    Fp2.setOne(E.C)
    pointInit(E.A24)
    E.isA24ComputedAndNormalized = false
    }

    static public func selectPoint(Q: EcPoint, P1: EcPoint, P2: EcPoint, option: Int64) {
    Fp2.select(Q.x, P1.x, P2.x, option)
    Fp2.select(Q.z, P1.z, P2.z, option)
    }

    static public func cswapPoints(P: EcPoint, Q: EcPoint, option: Int64) {
    Fp2.cswap(P.x, Q.x, option)
    Fp2.cswap(P.z, Q.z, option)
    }

    static public func normalizePoint(field: GfField, P: EcPoint) {
    field.fp2Inv(P.z)
    field.fp2Mul(P.x, P.x, P.z)
    Fp2.setOne(P.z)
    }

    static public func normalizeCurve(field: GfField, E: EcCurve) {
    field.fp2Inv(E.C)
    field.fp2Mul(E.A, E.A, E.C)
    Fp2.setOne(E.C)
    }

    static public func acToA24(field: GfField, A24: EcPoint, E: EcCurve) {
    if (E.isA24ComputedAndNormalized)        {
            EcPoint.copy(A24, E.A24) {
        ;
            return
    }
    field.fp2Add(A24.z, E.C, E.C)
    // 2C
    field.fp2Add(A24.x, E.A, A24.z)
    // A + 2C
    field.fp2Add(A24.z, A24.z, A24.z)
    // 4C
    }

    static public func a24ToAc(field: GfField, E: EcCurve, A24: EcPoint) {
    field.fp2Add(E.A, A24.x, A24.x)
    field.fp2Sub(E.A, E.A, A24.z)
    field.fp2Add(E.A, E.A, E.A)
    Fp2.copy(E.C, A24.z)
    }

    static public func curveNormalizeA24(field: GfField, E: EcCurve) {
    if (!E.isA24ComputedAndNormalized)        {
            acToA24(field, E.A24, E);
            normalizePoint(field, E.A24) {
        ;
            E.isA24ComputedAndNormalized = true
    }
    }

    static public func normalizeCurveAndA24(field: GfField, E: EcCurve) {
    if (Fp2.isOne(E.C) == 0)        {
            normalizeCurve(field, E) {
    }
    if (!E.isA24ComputedAndNormalized)        {
            // (A + 2) / 4 with A normalised
            field.fp2AddOne(E.A24.x, E.A);
            field.fp2AddOne(E.A24.x, E.A24.x);
            Fp.copy(E.A24.x.im, E.A.im);
            field.fp2Half(E.A24.x, E.A24.x);
            field.fp2Half(E.A24.x, E.A24.x);
            Fp2.setOne(E.A24.z) {
        ;
            E.isA24ComputedAndNormalized = true
    }
    }

    static public func isZero(P: EcPoint): Int64 {
    return Fp2.isZero(P.z)
    }

    static public func hasZeroCoordinate(P: EcPoint): Int64 {
    return Fp2.isZero(P.x) | Fp2.isZero(P.z)
    }

    static public func isEqual(field: GfField, P: EcPoint, Q: EcPoint): Int64 {
    let t0: Fp2 = Fp2.zero()
    let t1: Fp2 = Fp2.zero()
    let lZero: Int64 = isZero(P)
    let rZero: Int64 = isZero(Q)
    field.fp2Mul(t0, P.x, Q.z)
    field.fp2Mul(t1, P.z, Q.x)
    let lrEqual: Int64 = Fp2.isEqual(t0, t1)
    // Both zero OR both non-zero AND coordinate-products equal.
    s equal.        return (lZero & rZero) | (~lZero & ~rZero & lrEqual)
    }

    static public func curveVerifyA(field: GfField, A: Fp2): Int64 {
    let t: Fp2 = Fp2.one()
    field.fpAdd(t.re, t.re, t.re)
    // t = 2
    if (Fp2.isEqual(A, t) != 0) {
        return 0
    }
    field.fpNeg(t.re, t.re)
    // t = -2
    if (Fp2.isEqual(A, t) != 0) {
        return 0
    }
    return 1
    }

    static public func curveInitFromA(field: GfField, E: EcCurve, A: Fp2): Int64 {
    curveInit(E)
    Fp2.copy(E.A, A)
    return curveVerifyA(field, A)
    }

    static public func jInv(field: GfField, jInv: Fp2, curve: EcCurve) {
    let t0: Fp2 = Fp2.zero(), t1 = Fp2.zero()
    field.fp2Sqr(t1, curve.C)
    field.fp2Sqr(jInv, curve.A)
    field.fp2Add(t0, t1, t1)
    field.fp2Sub(t0, jInv, t0)
    field.fp2Sub(t0, t0, t1)
    field.fp2Sub(jInv, t0, t1)
    field.fp2Sqr(t1, t1)
    field.fp2Mul(jInv, jInv, t1)
    field.fp2Add(t0, t0, t0)
    field.fp2Add(t0, t0, t0)
    field.fp2Sqr(t1, t0)
    field.fp2Mul(t0, t0, t1)
    field.fp2Add(t0, t0, t0)
    field.fp2Add(t0, t0, t0)
    field.fp2Inv(jInv)
    field.fp2Mul(jInv, t0, jInv)
    }

    static public func isTwoTorsion(field: GfField, P: EcPoint, E: EcCurve): Int64 {
    if (isZero(P) != 0) {
        return 0
    }
    let t0: Fp2 = Fp2.zero(), t1 = Fp2.zero(), t2 = Fp2.zero()
    field.fp2Add(t0, P.x, P.z)
    field.fp2Sqr(t0, t0)
    field.fp2Sub(t1, P.x, P.z)
    field.fp2Sqr(t1, t1)
    field.fp2Sub(t2, t0, t1)
    field.fp2Add(t1, t0, t1)
    field.fp2Mul(t2, t2, E.A)
    field.fp2Mul(t1, t1, E.C)
    field.fp2Add(t1, t1, t1)
    field.fp2Add(t0, t1, t2)
    let xIsZero: Int64 = Fp2.isZero(P.x)
    let tmpIsZero: Int64 = Fp2.isZero(t0)
    return xIsZero | tmpIsZero
    }

    static public func isFourTorsion(field: GfField, P: EcPoint, E: EcCurve): Int64 {
    let test: EcPoint = EcPoint()
    EcArith.xDBL_A24(field, test, P, E.A24, E.isA24ComputedAndNormalized)
    return isTwoTorsion(field, test, E)
    }

    static public func isBasisFourTorsion(field: GfField, B: EcBasis, E: EcCurve): Int64 {
    let P2: EcPoint = EcPoint()
    let Q2: EcPoint = EcPoint()
    EcArith.xDBL_A24(field, P2, B.P, E.A24, E.isA24ComputedAndNormalized)
    EcArith.xDBL_A24(field, Q2, B.Q, E.A24, E.isA24ComputedAndNormalized)
    return isTwoTorsion(field, P2, E) & isTwoTorsion(field, Q2, E) & ~isEqual(field, P2, Q2)
    }

}