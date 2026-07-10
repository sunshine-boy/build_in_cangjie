// EcBiLadder.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.EcBiLadder
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math

class EcBiLadder {

    static public func xDBLMUL(S: EcPoint, P: EcPoint, k: BigInt, Q: EcPoint, l: BigInt, PQ: EcPoint, kbits: Int64, curve: EcCurve): Int64 {
    if (EcOps.hasZeroCoordinate(P) != 0            || EcOps.hasZeroCoordinate(Q) != 0            || EcOps.hasZeroCoordinate(PQ) != 0) {
        return 0
    }
    // Parities and sigma initialisation.
    (if(lisation.        int bitk0 = k.testBit(0)) { 1 } else { 0 })
    let bitl0: Int64 = (if(l.testBit(0)) { 1 } else { 0 })
    let sigma: Array<Int64> = Array<Int64>(2)
    sigma[0] = bitk0 ^ 1
    sigma[1] = bitl0 ^ 1
    let evens: Int64 = sigma[0] + sigma[1]
    let mevens: Int64 = -(evens & 1)
    // 0 if both even or both odd, else 0xFFFFFFFF
    // If both even or both odd, pick sigma = (0, 1).
    = (0, 1).        sigma[0] = sigma[0] & mevens
    sigma[1] = (sigma[1] & mevens) | (1 & ~mevens)
    // Convert even scalars to odd by subtracting 1.
    (if(acting 1.        BigInteger kT = bitk0 == 0) { k - BigInteger.ONE } else { k })
    let lT: BigInt = (if(bitl0 == 0) { l - BigInteger.ONE } else { l })
    // Scalar recoding into r[2i], r[2i+1] bits.
    +1] bits.        int[] r = new int[2 * kbits]
    let preSigma: Int64 = 0
    for (i in 0..kbits) {
        // If sigma[0] != preSigma, swap kT and lT.
        if ((sigma[0] ^ preSigma) != 0) {
            BigInteger tmp = kT;
                kT = lT;
                lT = tmp
        }
        int bs1Ip1, bs2Ip1
        if (i == kbits - 1) {
            bs1Ip1 = 0;
                bs2Ip1 = 0
        }
        else            {
                // C mp_shiftr returns OLD bit 0 (the LSB shifted out), then shifts.
                bs1Ip1 = kT.testBit(0) ? 1 : 0;
                bs2Ip1 = lT.testBit(0) ? 1 : 0;
                kT = kT.shiftRight(1);
                lT = lT.shiftRight(1);
            }
        let bs1I: Int64 = (if(kT.testBit(0)) { 1 } else { 0 })
        let bs2I: Int64 = (if(lT.testBit(0)) { 1 } else { 0 })
        r[2 * i] = bs1I ^ bs1Ip1
        r[2 * i + 1] = bs2I ^ bs2Ip1
        // Revert sigma if r[2i+1] is 1.
        r[2i+1] is 1.            preSigma = sigma[0]
        if (r[2 * i + 1] != 0) {
            int t = sigma[0];
                sigma[0] = sigma[1];
                sigma[1] = t
        }
    }
    let R: Array<EcPoint> = [EcPoint(), EcPoint(), EcPoint()]
    EcOps.pointInit(R[0])
    EcOps.selectPoint(R[1], P, Q, -sigma[0])
    EcOps.selectPoint(R[2], Q, P, -sigma[0])
    let DIFF1a: EcPoint = R[1].copy()
    let DIFF1b: EcPoint = R[2].copy()
    final GfField field = curve.field
    // R[2] ← P + Q via xADD.
    via xADD.        EcArith.xADD(field, R[2], R[1], R[2], PQ)
    if (EcOps.hasZeroCoordinate(R[2]) != 0) {
        return 0
    }
    let DIFF2a: EcPoint = R[2].copy()
    let DIFF2b: EcPoint = PQ.copy()
    let AIsZero: Bool = Fp2.isZero(curve.A) != 0
    let T: Array<EcPoint> = [EcPoint(), EcPoint(), EcPoint()]
    var i = kbits - 1
    while (i >= 0) {
        let h: Int64 = r[2 * i] + r[2 * i + 1]
        // in {0, 1, 2}
        var maskk: Int64
        maskk = -(h & 1)
        EcOps.selectPoint(T[0], R[0], R[1], maskk)
        maskk = -(h >> 1)
        EcOps.selectPoint(T[0], T[0], R[2], maskk)
        if (AIsZero)            {
                EcArith.xDBL_E0(field, T[0], T[0]) {
        }
        else            {
                EcArith.xDBL_A24(field, T[0], T[0], curve.A24, true);
            }
        maskk = -r[2 * i + 1]
        EcOps.selectPoint(T[1], R[0], R[1], maskk)
        EcOps.selectPoint(T[2], R[1], R[2], maskk)
        if (r[2 * i + 1] != 0)            {
                EcOps.cswapPoints(DIFF1a, DIFF1b, -1) {
        }
        EcArith.xADD(field, T[1], T[1], T[2], DIFF1a)
        EcArith.xADD(field, T[2], R[0], R[2], DIFF2a)
        if ((h & 1) != 0)            {
                EcOps.cswapPoints(DIFF2a, DIFF2b, -1) {
        }
        EcPoint.copy(R[0], T[0])
        EcPoint.copy(R[1], T[1])
        EcPoint.copy(R[2], T[2])
        i--
    }
    EcOps.selectPoint(S, R[0], R[1], mevens)
    let maskk: Int64 = -(bitk0 & bitl0)
    EcOps.selectPoint(S, S, R[2], maskk)
    return 1
    }

    static public func biscalarMul(res: EcPoint, scalarP: BigInt, scalarQ: BigInt, kbits: Int64, PQ: EcBasis, curve: EcCurve): Int64 {
    if (Fp2.isZero(PQ.PmQ.z) != 0) {
        return 0
    }
    if (kbits == 1)        {
            if (EcOps.isTwoTorsion(PQ.P, curve) == 0
                || EcOps.isTwoTorsion(PQ.Q, curve) == 0
                || EcOps.isTwoTorsion(PQ.PmQ, curve) == 0)
            {
                return 0;
            }
            int bP = scalarP.testBit(0) ? 1 : 0;
            int bQ = scalarQ.testBit(0) ? 1 : 0;
            if (bP == 0 && bQ == 0)
            {
                EcOps.pointInit(res);
            }
            else if (bP == 1 && bQ == 0)
            {
                EcPoint.copy(res, PQ.P);
            }
            else if (bP == 0)
            {
                EcPoint.copy(res, PQ.Q);
            }
            else
            {
                EcPoint.copy(res, PQ.PmQ) {
        ;
            }
            return 1
    }
    let E: EcCurve = curve.copy()
    if (Fp2.isZero(curve.A) == 0)        {
            EcOps.curveNormalizeA24(E) {
    }
    return xDBLMUL(res, PQ.P, scalarP, PQ.Q, scalarQ, PQ.PmQ, kbits, E)
    }

}