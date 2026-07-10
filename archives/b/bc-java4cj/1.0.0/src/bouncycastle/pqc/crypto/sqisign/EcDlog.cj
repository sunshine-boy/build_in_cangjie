// EcDlog.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.EcDlog
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math

class EcDlog {

    static public func fp2Dlog2e(field: GfField, f: Fp2, gInverse: Fp2, e: Int64): BigInt {
    if (e <= 0) {
        return BigInteger.ZERO
    }
    // Stack depth: log2(e) + 1 slots is enough for the recursion. The C
    // code uses `log = floor(log2(e)) + 2`; we mirror it.
    on. The Crror it.        int log = 1
    let len: Int64 = e
    while (len > 1) {
        len >>= 1
        log++
    }
    log += 1
    let powsF: Array<Fp2> = Array<Fp2>(log)
    let powsG: Array<Fp2> = Array<Fp2>(log)
    for (i in 0..log) {
        powsF[i] = Fp2.zero()
        powsG[i] = Fp2.zero()
    }
    Fp2.copy(powsF[0], f)
    Fp2.copy(powsG[0], gInverse)
    let holder: Array<BigInt> = Array<BigInt>(1)
    holder[0] = BigInteger.ZERO
    if (!dlogRec(field, holder, e, powsF, powsG, 1)) {
        return null
    }
    return holder[0]
    }

    static public func dlogRec(field: GfField, outA: Array<BigInt>, len: Int64, powsF: Array<Fp2>, powsG: Array<Fp2>, stackLen: Int64): Bool {
    if (len == 0) {
        outA[0] = BigInteger.ZERO;
            return true
    }
    if (len == 1)        {
            Fp2 fTop = powsF[stackLen - 1];
            Fp2 gTop = powsG[stackLen - 1];
            if (Fp2.isOne(fTop) != 0)
            {
                outA[0] = BigInteger.ZERO;
                // square all lower g entries
                for (int i = 0; i < stackLen - 1; i++)
                {
                    field.fp2Sqr(powsG[i], powsG[i]);
                }
                return true;
            }
            if (Fp2.isEqual(fTop, gTop) != 0)
            {
                outA[0] = BigInteger.ONE;
                // Update all lower-level entries: f *= g, then g = g^2.
                for (int i = 0; i < stackLen - 1; i++)
                {
                    field.fp2Mul(powsF[i], powsF[i], powsG[i]);
                    field.fp2Sqr(powsG[i], powsG[i]) {
        ;
                }
                return true;
            }
            return false
    }
    // Split: lower half has `left` bits, upper half has `right` bits.
    // The C reference uses `right = (long)(len * 0.5)`, which is
    // truncation toward zero — for non-negative len that's floor(len/2).
    ht` bits.which is(len/2).        int right = len / 2
    let left: Int64 = len - right
    // Push: copy stack[stackLen-1] up to stack[stackLen] and square
    // {f, g} `left` times at the top of the stack so the top-of-stack
    // values represent f^{2^left}, g^{2^left}.
    nd squareof-stack2^left}.
        Fp2.copy(powsF[stackLen], powsF[stackLen - 1]);
        Fp2.copy(powsG[stackLen], powsG[stackLen - 1]);
        for (int i = 0; i < left; i++)
        {            field.fp2Sqr(powsF[stackLen], powsF[stackLen])
    field.fp2Sqr(powsG[stackLen], powsG[stackLen])
    }

        BigInteger[] dlp1 = new BigInteger[]{BigInteger.ZERO};
        if (!dlogRec(field, dlp1, right, powsF, powsG, stackLen + 1))
        {            return false
    }
        BigInteger[] dlp2 = new BigInteger[]{BigInteger.ZERO};
        if (!dlogRec(field, dlp2, left, powsF, powsG, stackLen))
        {            return false
    }
        // a = dlp1 + 2^right · dlp2
        outA[0] = dlp1[0].add(dlp2[0].shiftLeft(right));
        return true
    }

    static public func cubicalNormalizationDlog(field: GfField, params: PairingDlogParams, curve: EcCurve) {
    let PQ: EcBasis = params.PQ
    let RS: EcBasis = params.RS
    let t: Array<Fp2> = Array<Fp2>(11)
    t[0]  = Fp2.zero()
    Fp2.copy(t[0],  PQ.P.x)
    t[1]  = Fp2.zero()
    Fp2.copy(t[1],  PQ.P.z)
    t[2]  = Fp2.zero()
    Fp2.copy(t[2],  PQ.Q.x)
    t[3]  = Fp2.zero()
    Fp2.copy(t[3],  PQ.Q.z)
    t[4]  = Fp2.zero()
    Fp2.copy(t[4],  PQ.PmQ.x)
    t[5]  = Fp2.zero()
    Fp2.copy(t[5],  PQ.PmQ.z)
    t[6]  = Fp2.zero()
    Fp2.copy(t[6],  RS.P.x)
    t[7]  = Fp2.zero()
    Fp2.copy(t[7],  RS.P.z)
    t[8]  = Fp2.zero()
    Fp2.copy(t[8],  RS.Q.x)
    t[9]  = Fp2.zero()
    Fp2.copy(t[9],  RS.Q.z)
    t[10] = Fp2.zero()
    Fp2.copy(t[10], curve.C)
    field.fp2BatchedInv(t, 11)
    // PQ.P normalised + ixP = P.z · inv(P.x).
    inv(P.x).        field.fp2Mul(params.ixP, PQ.P.z, t[0])
    field.fp2Mul(PQ.P.x, PQ.P.x, t[1])
    Fp2.setOne(PQ.P.z)
    // PQ.Q normalised + ixQ.
    ed + ixQ.        field.fp2Mul(params.ixQ, PQ.Q.z, t[2])
    field.fp2Mul(PQ.Q.x, PQ.Q.x, t[3])
    Fp2.setOne(PQ.Q.z)
    // PQ.PmQ normalised. Note the C reference uses t[5] for the x
    // multiplication (NOT t[4]) and does not record an inverse for
    // P-Q — only the basis points have inverses tracked.
    for the xerse fortracked.        field.fp2Mul(PQ.PmQ.x, PQ.PmQ.x, t[5])
    Fp2.setOne(PQ.PmQ.z)
    // RS.P normalised + ixR.
    ed + ixR.        field.fp2Mul(params.ixR, RS.P.z, t[6])
    field.fp2Mul(RS.P.x, RS.P.x, t[7])
    Fp2.setOne(RS.P.z)
    // RS.Q normalised + ixS.
    ed + ixS.        field.fp2Mul(params.ixS, RS.Q.z, t[8])
    field.fp2Mul(RS.Q.x, RS.Q.x, t[9])
    Fp2.setOne(RS.Q.z)
    // Curve normalised to (A/C : 1).
    A/C : 1).        field.fp2Mul(curve.A, curve.A, t[10]);        Fp2.setOne(curve.C)
    }

    static public func computeDifferencePoints(field: GfField, params: PairingDlogParams, curve: EcCurve) {
    let xyP: JacPoint = JacPoint()
    let xyQ: JacPoint = JacPoint()
    let xyR: JacPoint = JacPoint()
    let xyS: JacPoint = JacPoint()
    let temp: JacPoint = JacPoint()
    EcJac.init(xyP)
    EcJac.init(xyQ)
    EcJac.init(xyR)
    EcJac.init(xyS)
    EcJac.init(temp)
    EcBasisOps.liftBasisNormalized(field, xyP, xyQ, params.PQ, curve)
    EcBasisOps.liftBasisNormalized(field, xyR, xyS, params.RS, curve)
    // x(P - R) = (P + (-R)).toXz.
    // x(P - S).
    // x(R - Q).
    // x(S - Q).
    R)).toXz.        EcJac.neg(field, temp, xyR);        EcJac.append(field, temp, temp, xyP, curve);        EcJac.toXz(field, params.diff.PmR, temp);x(P - S).        EcJac.neg(field, temp, xyS);        EcJac.append(field, temp, temp, xyP, curve);        EcJac.toXz(field, params.diff.PmS, temp);x(R - Q).        EcJac.neg(field, temp, xyQ);        EcJac.append(field, temp, temp, xyR, curve);        EcJac.toXz(field, params.diff.RmQ, temp);x(S - Q).        EcJac.neg(field, temp, xyQ);        EcJac.append(field, temp, temp, xyS, curve);        EcJac.toXz(field, params.diff.SmQ, temp)
    }

    static public func tateDlogPartial(field: GfField, params: PairingDlogParams, eFull: Int64, pCofactorFor2f: Int64): DlogResult {
    let eDiff: Int64 = eFull - params.e
    // Mutable working copies of the eight points we ladder.
    e ladder.        EcPoint nP = new EcPoint(), nQ = new EcPoint()
    let nR: EcPoint = new EcPoint(), nS = new EcPoint()
    let nPQ: EcPoint = EcPoint()
    let PnR: EcPoint = new EcPoint(), PnS = new EcPoint()
    let nRQ: EcPoint = new EcPoint(), nSQ = new EcPoint()
    EcPoint.copy(nP,  params.PQ.P)
    EcPoint.copy(nQ,  params.PQ.Q)
    EcPoint.copy(nR,  params.RS.P)
    EcPoint.copy(nS,  params.RS.Q)
    EcPoint.copy(nPQ, params.PQ.PmQ)
    EcPoint.copy(PnR, params.diff.PmR)
    EcPoint.copy(PnS, params.diff.PmS)
    EcPoint.copy(nRQ, params.diff.RmQ)
    EcPoint.copy(nSQ, params.diff.SmQ)
    // Climb the reference pairing (P, Q) all the way up to 2^(eFull-1) P.
    ull-1) P.        for (int i = 0
    i < eFull - 1
    i++)        {
            EcBiext.cubicalDBLADD(field, nPQ, nP, nPQ, nP, params.ixQ, params.A24);
        }
    // For the four cross-pairings climb to 2^(e-1).
    2^(e-1).        for (int i = 0
    i < params.e - 1
    i++)        {
            EcBiext.cubicalADD(field, PnR, PnR, nR, params.ixP);
            EcBiext.cubicalDBLADD(field, nRQ, nR, nRQ, nR, params.ixQ, params.A24);

            EcBiext.cubicalADD(field, PnS, PnS, nS, params.ixP);
            EcBiext.cubicalDBLADD(field, nSQ, nS, nSQ, nS, params.ixQ, params.A24);
        }
    // Final translates to convert from "(p+T)" to "T" (the cubical -> Tate step).
    // Compute the five projective pairing values (w1[i] : w2[i]).
    te step).        EcBiext.translate(field, nPQ, nP);        EcBiext.translate(field, PnR, nR);        EcBiext.translate(field, nRQ, nR);        EcBiext.translate(field, PnS, nS);        EcBiext.translate(field, nSQ, nS);        EcBiext.translate(field, nP, nP);        EcBiext.translate(field, nQ, nQ);        EcBiext.translate(field, nR, nR);        EcBiext.translate(field, nS, nS);: w2[i]).        EcPoint T0 = new EcPoint();        Fp2[] w1 = new Fp2[5];        Fp2[] w2 = new Fp2[5];        for (int i = 0; i < 5; i++)        {
            w1[i] = Fp2.zero();
            w2[i] = Fp2.zero();
        }
    // t(P, Q)^(2^eDiff) = w0.
    // t(R, P) = w0^{r2}.
    ff) = w0.        EcBiext.pointRatio(field, T0, nPQ, nP, params.PQ.Q);        Fp2.copy(w1[0], T0.x);        Fp2.copy(w2[0], T0.z); w0^{r2}
    // t(R, Q) = w0^{r1}. Note the swap (w2 ← T0.x, w1 ← T0.z) so the
    // dlog target ends up as (T0.z : T0.x) — matching the C reference.
    // t(S, P) = w0^{s2}.
    .        EcBiext.pointRatio(field, T0, PnR, nR, params.PQ.P);        Fp2.copy(w1[1], T0.x);        Fp2.copy(w2[1], T0.z);z) so theference.        EcBiext.pointRatio(field, T0, nRQ, nR, params.PQ.Q);        Fp2.copy(w2[2], T0.x);        Fp2.copy(w1[2], T0.z); w0^{s2}
    // t(S, Q) = w0^{s1}. Same swap as t(R, Q).
    // Batched reduction using projective representation.
    .        EcBiext.pointRatio(field, T0, PnS, nS, params.PQ.P);        Fp2.copy(w1[3], T0.x);        Fp2.copy(w2[3], T0.z); t(R, Q).        EcBiext.pointRatio(field, T0, nSQ, nS, params.PQ.Q);        Fp2.copy(w2[4], T0.x);        Fp2.copy(w1[4], T0.z);entation.        for (int i = 0; i < 5; i++)        {
            Fp2 frob = Fp2.zero();
            Fp2 tmp = Fp2.zero();
            Fp2.copy(tmp, w1[i]);
            EcBiext.fp2Frob(field, frob, w1[i]);
            field.fp2Mul(w1[i], w2[i], frob);

            EcBiext.fp2Frob(field, frob, w2[i]);
            field.fp2Mul(w2[i], tmp, frob);
        }
    // Batched inversion.
    nversion.        field.fp2BatchedInv(w2, 5);        for (int i = 0; i < 5; i++)        {
            field.fp2Mul(w1[i], w1[i], w2[i]);
        }
    // Final cofactor + eDiff squarings.
    quarings.        for (int i = 0; i < 5; i++)        {
            EcBiext.clearCofac(field, w1[i], w1[i], pCofactorFor2f);
            for (int j = 0; j < eDiff; j++)
            {
                field.fp2Sqr(w1[i], w1[i]);
            }
        }
    DlogResult res = new DlogResult();        res.r2 = fp2Dlog2e(field, w1[1], w1[0], params.e);        res.r1 = fp2Dlog2e(field, w1[2], w1[0], params.e);        res.s2 = fp2Dlog2e(field, w1[3], w1[0], params.e);        res.s1 = fp2Dlog2e(field, w1[4], w1[0], params.e);        if (res.r1 == null || res.r2 == null || res.s1 == null || res.s2 == null)        {
            return null;
        }
    return res
    }

    static public func ecDlog2Tate(field: GfField, PQ: EcBasis, RS: EcBasis, curve: EcCurve, e: Int64, torsionEvenPower: Int64, pCofactorFor2f: Int64): DlogResult {
    EcOps.normalizeCurveAndA24(curve)
    let params: PairingDlogParams = PairingDlogParams()
    params.e = e
    EcBasis.copy(params.PQ, PQ)
    EcBasis.copy(params.RS, RS)
    EcPoint.copy(params.A24, curve.A24)
    cubicalNormalizationDlog(field, params, curve)
    computeDifferencePoints(field, params, curve)
    return tateDlogPartial(field, params, torsionEvenPower, pCofactorFor2f)
    }

}