// HdOps.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.HdOps
// 模块: bouncycastle::pqc::crypto::sqisign

class HdOps {

    static public func doubleCouplePoint(out: ThetaCouplePoint, in: ThetaCouplePoint, E1E2: ThetaCoupleCurve) {
    EcLadder.dbl(out.P1, in.P1, E1E2.E1)
    EcLadder.dbl(out.P2, in.P2, E1E2.E2)
    }

    static public func doubleCouplePointIter(out: ThetaCouplePoint, n: Int64, in: ThetaCouplePoint, E1E2: ThetaCoupleCurve) {
    if (n == 0)        {
            ThetaCouplePoint.copy(out, in) {
        ;
            return
    }
    doubleCouplePoint(out, in, E1E2)
    for (i in 0..n - 1) {
        doubleCouplePoint(out, out, E1E2)
    }
    }

    static public func doubleCoupleJacPoint(out: ThetaCoupleJacPoint, in: ThetaCoupleJacPoint, E1E2: ThetaCoupleCurve) {
    EcJac.dbl(out.P1, in.P1, E1E2.E1)
    EcJac.dbl(out.P2, in.P2, E1E2.E2)
    }

    static public func doubleCoupleJacPointIter(out: ThetaCoupleJacPoint, n: Int64, in: ThetaCoupleJacPoint, E1E2: ThetaCoupleCurve) {
    if (n == 0)        {
            ThetaCoupleJacPoint.copy(out, in) {
        ;
            return
    }
    if (n == 1)        {
            doubleCoupleJacPoint(out, in, E1E2) {
        ;
            return
    }
    // Use each curve's field — the per-iteration dblW call has no curve
    // parameter and would otherwise fall through to the lvl1 default.
    no curvedefault.        org.bouncycastle.pqc.crypto.sqisign.GfField f1 = E1E2.E1.field
    org.bouncycastle.pqc.crypto.sqisign.GfField f2 = E1E2.E2.field
    let a1: Fp2 = Fp2.zero(), a2 = Fp2.zero()
    let t1: Fp2 = Fp2.zero(), t2 = Fp2.zero()
    EcJac.toWs(out.P1, t1, a1, in.P1, E1E2.E1)
    EcJac.toWs(out.P2, t2, a2, in.P2, E1E2.E2)
    EcJac.dblW(f1, out.P1, t1, out.P1, t1)
    EcJac.dblW(f2, out.P2, t2, out.P2, t2)
    for (i in 0..n - 1) {
        EcJac.dblW(f1, out.P1, t1, out.P1, t1)
        EcJac.dblW(f2, out.P2, t2, out.P2, t2)
    }
    EcJac.fromWs(out.P1, out.P1, a1, E1E2.E1)
    EcJac.fromWs(out.P2, out.P2, a2, E1E2.E2)
    }

    static public func coupleJacToXz(field: org.bouncycastle.pqc.crypto.sqisign.GfField, P: ThetaCouplePoint, xyP: ThetaCoupleJacPoint) {
    EcJac.toXz(field, P.P1, xyP.P1)
    EcJac.toXz(field, P.P2, xyP.P2)
    }

    static public func copyBasesToKernel(ker: ThetaKernelCouplePoints, B1: EcBasis, B2: EcBasis) {
    EcPoint.copy(ker.T1.P1, B1.P)
    EcPoint.copy(ker.T2.P1, B1.Q)
    EcPoint.copy(ker.T1m2.P1, B1.PmQ)
    EcPoint.copy(ker.T1.P2, B2.P)
    EcPoint.copy(ker.T2.P2, B2.Q)
    EcPoint.copy(ker.T1m2.P2, B2.PmQ)
    }

}