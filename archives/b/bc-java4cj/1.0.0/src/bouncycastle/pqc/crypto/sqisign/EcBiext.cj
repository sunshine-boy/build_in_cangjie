// EcBiext.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.EcBiext
// 模块: bouncycastle::pqc::crypto::sqisign

class EcBiext {

    static public func cubicalADD(field: GfField, R: EcPoint, P: EcPoint, Q: EcPoint, ixPQ: Fp2) {
    let t0: Fp2 = Fp2.zero(), t1 = Fp2.zero()
    let t2: Fp2 = Fp2.zero(), t3 = Fp2.zero()
    field.fp2Add(t0, P.x, P.z)
    field.fp2Sub(t1, P.x, P.z)
    field.fp2Add(t2, Q.x, Q.z)
    field.fp2Sub(t3, Q.x, Q.z)
    field.fp2Mul(t0, t0, t3)
    field.fp2Mul(t1, t1, t2)
    field.fp2Add(t2, t0, t1)
    field.fp2Sub(t3, t0, t1)
    field.fp2Sqr(R.z, t3)
    field.fp2Sqr(t2, t2)
    field.fp2Mul(R.x, ixPQ, t2)
    }

    static public func cubicalDBLADD(field: GfField, PpQ: EcPoint, QQ: EcPoint, P: EcPoint, Q: EcPoint, ixPQ: Fp2, A24: EcPoint) {
    let t0: Fp2 = Fp2.zero(), t1 = Fp2.zero()
    let t2: Fp2 = Fp2.zero(), t3 = Fp2.zero()
    field.fp2Add(t0, P.x, P.z)
    field.fp2Sub(t1, P.x, P.z)
    field.fp2Add(PpQ.x, Q.x, Q.z)
    field.fp2Sub(t3, Q.x, Q.z)
    field.fp2Sqr(t2, PpQ.x)
    field.fp2Sqr(QQ.z, t3)
    field.fp2Mul(t0, t0, t3)
    field.fp2Mul(t1, t1, PpQ.x)
    field.fp2Add(PpQ.x, t0, t1)
    field.fp2Sub(t3, t0, t1)
    field.fp2Sqr(PpQ.z, t3)
    field.fp2Sqr(PpQ.x, PpQ.x)
    field.fp2Mul(PpQ.x, ixPQ, PpQ.x)
    field.fp2Sub(t3, t2, QQ.z)
    field.fp2Mul(QQ.x, t2, QQ.z)
    field.fp2Mul(t0, t3, A24.x)
    field.fp2Add(t0, t0, QQ.z)
    field.fp2Mul(QQ.z, t0, t3)
    }

    static public func biextLadder2e(field: GfField, e: Int64, PnQ: EcPoint, nQ: EcPoint, PQ: EcPoint, Q: EcPoint, ixP: Fp2, A24: EcPoint) {
    EcPoint.copy(PnQ, PQ)
    EcPoint.copy(nQ, Q)
    for (i in 0..e) {
        cubicalDBLADD(field, PnQ, nQ, PnQ, nQ, ixP, A24)
    }
    }

    static public func pointRatio(field: GfField, R: EcPoint, PnQ: EcPoint, nQ: EcPoint, P: EcPoint) {
    field.fp2Mul(R.x, nQ.x, P.x)
    Fp2.copy(R.z, PnQ.x)
    }

    static public func translate(field: GfField, P: EcPoint, T: EcPoint) {
    let t0: Fp2 = Fp2.zero(), t1 = Fp2.zero()
    let PXnew: Fp2 = Fp2.zero(), PZnew = Fp2.zero()
    field.fp2Mul(t0, T.x, P.x)
    field.fp2Mul(t1, T.z, P.z)
    field.fp2Sub(PXnew, t0, t1)
    field.fp2Mul(t0, T.z, P.x)
    field.fp2Mul(t1, T.x, P.z)
    field.fp2Sub(PZnew, t0, t1)
    let TAisZero: Int64 = Fp2.isZero(T.x)
    Fp2.select(PXnew, PXnew, P.z, TAisZero)
    Fp2.select(PZnew, PZnew, P.x, TAisZero)
    let TBisZero: Int64 = Fp2.isZero(T.z)
    Fp2.select(PXnew, PXnew, P.x, TBisZero)
    Fp2.select(PZnew, PZnew, P.z, TBisZero)
    Fp2.copy(P.x, PXnew)
    Fp2.copy(P.z, PZnew)
    }

    static public func monodromyI(field: GfField, R: EcPoint, pairingData: PairingParams, swapPQ: Bool) {
    let ixP: Fp2 = Fp2.zero()
    let P: EcPoint = new EcPoint(), Q = new EcPoint()
    let PnQ: EcPoint = new EcPoint(), nQ = new EcPoint()
    if (!swapPQ)        {
            EcPoint.copy(P, pairingData.P);
            EcPoint.copy(Q, pairingData.Q);
            Fp2.copy(ixP, pairingData.ixP) {
    }
    else        {
            EcPoint.copy(P, pairingData.Q);
            EcPoint.copy(Q, pairingData.P);
            Fp2.copy(ixP, pairingData.ixQ);
        }
    biextLadder2e(field, pairingData.e - 1, PnQ, nQ, pairingData.PQ, Q, ixP, pairingData.A24)
    translate(field, PnQ, nQ)
    translate(field, nQ, nQ)
    pointRatio(field, R, PnQ, nQ, P)
    }

    static public func cubicalNormalization(field: GfField, pairingData: PairingParams, P: EcPoint, Q: EcPoint) {
    let t: Array<Fp2> = [P.x.copy(), P.z.copy(), Q.x.copy(), Q.z.copy()]
    field.fp2BatchedInv(t, 4)
    field.fp2Mul(pairingData.ixP, P.z, t[0])
    field.fp2Mul(pairingData.ixQ, Q.z, t[2])
    field.fp2Mul(pairingData.P.x, P.x, t[1])
    field.fp2Mul(pairingData.Q.x, Q.x, t[3])
    Fp2.setOne(pairingData.P.z)
    Fp2.setOne(pairingData.Q.z)
    }

    static public func weilN(field: GfField, r: Fp2, pairingData: PairingParams) {
    let R0: EcPoint = new EcPoint(), R1 = new EcPoint()
    monodromyI(field, R0, pairingData, true)
    monodromyI(field, R1, pairingData, false)
    field.fp2Mul(r, R0.x, R1.z)
    field.fp2Inv(r)
    field.fp2Mul(r, r, R0.z)
    field.fp2Mul(r, r, R1.x)
    }

    static public func weil(field: GfField, r: Fp2, e: Int64, P: EcPoint, Q: EcPoint, PQ: EcPoint, E: EcCurve) {
    let pairingData: PairingParams = PairingParams()
    pairingData.e = e
    cubicalNormalization(field, pairingData, P, Q)
    EcPoint.copy(pairingData.PQ, PQ)
    EcOps.curveNormalizeA24(E)
    EcPoint.copy(pairingData.A24, E.A24)
    weilN(field, r, pairingData)
    }

    static public func fp2Frob(field: GfField, out: Fp2, in: Fp2) {
    Fp.copy(out.re, in.re)
    field.fpNeg(out.im, in.im)
    }

    static public func clearCofac(field: GfField, r: Fp2, a: Fp2, pCofactorFor2f: Int64) {
    let exp: Int64 = pCofactorFor2f >>> 1
    let x: Fp2 = Fp2.zero()
    Fp2.copy(x, a)
    Fp2.copy(r, a)
    while (exp > 0)        {
            field.fp2Sqr(r, r);
            if ((exp & 1L) != 0)
            {
                field.fp2Mul(r, r, x) {
        }
            exp >>>= 1
    }
    }

}