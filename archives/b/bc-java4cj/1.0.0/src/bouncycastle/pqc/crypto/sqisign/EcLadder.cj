// EcLadder.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.EcLadder
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math

class EcLadder {

    static public func dbl(field: GfField, res: EcPoint, P: EcPoint, curve: EcCurve) {
    if (curve.isA24ComputedAndNormalized)        {
            EcArith.xDBL_A24(field, res, P, curve.A24, true) {
    }
    else        {
            // xDBL takes (X : Z) for AC; reuse the curve's A/C as a "fake" point.
            EcPoint AC = new EcPoint();
            Fp2.copy(AC.x, curve.A);
            Fp2.copy(AC.z, curve.C);
            EcArith.xDBL(field, res, P, AC);
        }
    }

    static public func dblIter(field: GfField, res: EcPoint, n: Int64, P: EcPoint, curve: EcCurve) {
    if (n == 0)        {
            EcPoint.copy(res, P) {
        ;
            return
    }
    if (n > 50)        {
            EcOps.curveNormalizeA24(field, curve) {
    }
    if (curve.isA24ComputedAndNormalized)        {
            EcArith.xDBL_A24(field, res, P, curve.A24, true);
            for (int i = 0; i < n - 1; i++)
            {
                EcArith.xDBL_A24(field, res, res, curve.A24, true) {
        ;
            }
    }
    else        {
            EcPoint AC = new EcPoint();
            Fp2.copy(AC.x, curve.A);
            Fp2.copy(AC.z, curve.C);
            EcArith.xDBL(field, res, P, AC);
            for (int i = 0; i < n - 1; i++)
            {
                EcArith.xDBL(field, res, res, AC);
            }
        }
    }

    static public func dblIterBasis(field: GfField, res: EcBasis, n: Int64, B: EcBasis, curve: EcCurve) {
    dblIter(field, res.P, n, B.P, curve)
    dblIter(field, res.Q, n, B.Q, curve)
    dblIter(field, res.PmQ, n, B.PmQ, curve)
    }

    static public func xMUL(field: GfField, Q: EcPoint, P: EcPoint, k: BigInt, kbits: Int64, curve: EcCurve) {
    let A24: EcPoint = EcPoint()
    if (!curve.isA24ComputedAndNormalized)        {
            // A24 = (A + 2C : 4C) computed on the fly
            field.fp2Add(A24.x, curve.C, curve.C);
            field.fp2Add(A24.z, A24.x, A24.x);
            field.fp2Add(A24.x, A24.x, curve.A) {
    }
    else        {
            EcPoint.copy(A24, curve.A24);
        }
    let R0: EcPoint = EcPoint()
    EcOps.pointInit(R0)
    let R1: EcPoint = P.copy()
    let prevbit: Int64 = 0
    var i = kbits - 1
    while (i >= 0) {
        let bit: Int64 = (if(k.testBit(i)) { 1 } else { 0 })
        let swap: Int64 = bit ^ prevbit
        prevbit = bit
        let mask: Int64 = -swap
        EcOps.cswapPoints(R0, R1, mask)
        EcArith.xDBLADD(field, R0, R1, R0, R1, P, A24, curve.isA24ComputedAndNormalized)
        i--
    }
    let finalSwap: Int64 = -prevbit
    EcOps.cswapPoints(R0, R1, finalSwap)
    Fp2.copy(Q.x, R0.x)
    Fp2.copy(Q.z, R0.z)
    }

    static public func mul(field: GfField, res: EcPoint, scalar: BigInt, kbits: Int64, P: EcPoint, curve: EcCurve) {
    if (kbits > 50)        {
            EcOps.curveNormalizeA24(field, curve) {
    }
    xMUL(field, res, P, scalar, kbits, curve)
    }

    static public func ladder3pt(field: GfField, R: EcPoint, m: BigInt, mbits: Int64, P: EcPoint, Q: EcPoint, PQ: EcPoint, E: EcCurve): Int64 {
    if (!E.isA24ComputedAndNormalized) {
        return 0
    }
    if (Fp2.isOne(E.A24.z) == 0) {
        return 0
    }
    if (EcOps.hasZeroCoordinate(PQ) != 0) {
        return 0
    }
    let X0: EcPoint = Q.copy()
    let X1: EcPoint = P.copy()
    let X2: EcPoint = PQ.copy()
    for (i in 0..mbits) {
        let bit: Int64 = (if(m.testBit(i)) { 1 } else { 0 })
        let mask: Int64 = -((bit ^ 1) & 1)
        // swap if bit == 0
        EcOps.cswapPoints(X1, X2, mask)
        EcArith.xDBLADD(field, X0, X1, X0, X1, X2, E.A24, true)
        EcOps.cswapPoints(X1, X2, mask)
    }
    EcPoint.copy(R, X1)
    return 1
    }

}