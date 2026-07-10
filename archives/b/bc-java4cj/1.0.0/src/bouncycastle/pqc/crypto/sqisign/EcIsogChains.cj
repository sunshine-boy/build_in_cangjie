// EcIsogChains.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.EcIsogChains
// 模块: bouncycastle::pqc::crypto::sqisign

class EcIsogChains {

    static public func evalEvenStrategy(field: GfField, curve: EcCurve, points: Array<EcPoint>, lenPoints: Int64, kernel: EcPoint, isogLen: Int64): Int64 {
    EcOps.curveNormalizeA24(field, curve)
    let A24: EcPoint = curve.A24.copy()
    // The C uses ⌈log₂(isogLen)⌉ + 1 stack slots.
    ck slots.        int space = 1
    for (i in 0..isogLen) {
        space++
    }
    let splits: Array<EcPoint> = Array<EcPoint>(space)
    let todo: Array<Int64> = Array<Int64>(space)
    for (i in 0..space) {
        splits[i] = new EcPoint()
    }
    EcPoint.copy(splits[0], kernel)
    todo[0] = isogLen
    let current: Int64 = 0
    for (j in 0..isogLen / 2) {
        // Walk down until we find a point of order 4.
        while (todo[current] != 2)            {
                current++;
                EcPoint.copy(splits[current], splits[current - 1]);
                int numDbls = todo[current - 1] / 4 * 2 + todo[current - 1] % 2;
                todo[current] = todo[current - 1] - numDbls;
                while (numDbls-- > 0)
                {
                    EcArith.xDBL_A24(field, splits[current], splits[current], A24, false) {
            }
        }
        if (j == 0)            {
                if (EcOps.isFourTorsion(field, splits[current], curve) == 0)
                {
                    return -1;
                }
                EcPoint T = new EcPoint();
                EcArith.xDBL_A24(field, T, splits[current], A24, false);
                if (Fp2.isZero(T.x) != 0) {
            return -1; // special isogeny disallowed
                }
        }
        // 4-isogeny
        // 4-isogeny
        let kps4: EcKps4 = EcKps4()
        EcIsog.xisog_4(field, kps4, A24, splits[current])
        EcIsog.xeval_4(field, splits, splits, current, kps4)
        for (i in 0..current) {
            todo[i] -= 2
        }
        EcIsog.xeval_4(field, points, points, lenPoints, kps4)
        current--
    }
    // Trailing 2-isogeny when length is odd.
    h is odd.        if ((isogLen & 1) != 0)        {
            if (isogLen == 1 && EcOps.isTwoTorsion(field, splits[0], curve) == 0)
            {
                return -1;
            }
            if (Fp2.isZero(splits[0].x) != 0)
            {
                return -1;
            }
            EcKps2 kps2 = new EcKps2();
            EcIsog.xisog_2(field, kps2, A24, splits[0]);
            EcIsog.xeval_2(field, points, points, lenPoints, kps2);
        }
    EcOps.a24ToAc(field, curve, A24)
    curve.isA24ComputedAndNormalized = false
    return 0
    }

    static public func evalEven(field: GfField, image: EcCurve, phi: EcIsogEven, points: Array<EcPoint>, lenPoints: Int64): Int64 {
    EcCurve.copy(image, phi.curve)
    return evalEvenStrategy(field, image, points, lenPoints, phi.kernel, phi.size)
    }

    static public func evalSmallChain(field: GfField, curve: EcCurve, kernel: EcPoint, len: Int64, points: Array<EcPoint>, lenPoints: Int64, special: Bool): Int64 {
    let A24: EcPoint = EcPoint()
    EcOps.acToA24(field, A24, curve)
    let kps: EcKps2 = EcKps2()
    let smallK: EcPoint = EcPoint()
    let bigK: EcPoint = kernel.copy()
    for (i in 0..len) {
        EcPoint.copy(smallK, bigK)
        for (jj in 0..len - i - 1) {
            EcArith.xDBL_A24(field, smallK, smallK, A24, false)
        }
        if (i == 0 && EcOps.isTwoTorsion(field, smallK, curve) == 0) {
            return -1
        }
        if (Fp2.isZero(smallK.x) != 0)            {
                if (special)
                {
                    EcPoint B24 = new EcPoint();
                    EcIsog.xisog_2_singular(field, kps, B24, A24);
                    EcPoint[] bigKArr = new EcPoint[]{bigK};
                    EcIsog.xeval_2_singular(field, bigKArr, bigKArr, 1, kps);
                    EcIsog.xeval_2_singular(field, points, points, lenPoints, kps);
                    EcPoint.copy(A24, B24) {
        }
        else {
            return -1;
                }
        }
        else            {
                EcIsog.xisog_2(field, kps, A24, smallK);
                EcPoint[] bigKArr = new EcPoint[]{bigK};
                EcIsog.xeval_2(field, bigKArr, bigKArr, 1, kps);
                EcIsog.xeval_2(field, points, points, lenPoints, kps);
            }
    }
    EcOps.a24ToAc(field, curve, A24)
    curve.isA24ComputedAndNormalized = false
    return 0
    }

    static public func isomorphism(field: GfField, isom: EcIsom, from: EcCurve, to: EcCurve): Int64 {
    let t0: Fp2 = Fp2.zero(), t1 = Fp2.zero()
    let t2: Fp2 = Fp2.zero(), t3 = Fp2.zero(), t4 = Fp2.zero()
    field.fp2Mul(t0, from.A, from.C)
    field.fp2Mul(t1, to.A, to.C)
    field.fp2Mul(t2, t1, to.C)
    field.fp2Add(t3, t2, t2)
    field.fp2Add(t3, t3, t3)
    field.fp2Add(t3, t3, t3)
    field.fp2Add(t2, t2, t3)
    field.fp2Sqr(t3, to.A)
    field.fp2Mul(t3, t3, to.A)
    field.fp2Add(t3, t3, t3)
    field.fp2Sub(isom.Nx, t3, t2)
    field.fp2Mul(t2, t0, from.A)
    field.fp2Sqr(t3, from.C)
    field.fp2Mul(t3, t3, from.C)
    field.fp2Add(t4, t3, t3)
    field.fp2Add(t3, t4, t3)
    field.fp2Sub(t3, t3, t2)
    field.fp2Mul(isom.Nx, isom.Nx, t3)
    field.fp2Mul(t2, t0, from.C)
    field.fp2Add(t3, t2, t2)
    field.fp2Add(t3, t3, t3)
    field.fp2Add(t3, t3, t3)
    field.fp2Add(t2, t2, t3)
    field.fp2Sqr(t3, from.A)
    field.fp2Mul(t3, t3, from.A)
    field.fp2Add(t3, t3, t3)
    field.fp2Sub(isom.D, t3, t2)
    field.fp2Mul(t2, t1, to.A)
    field.fp2Sqr(t3, to.C)
    field.fp2Mul(t3, t3, to.C)
    field.fp2Add(t4, t3, t3)
    field.fp2Add(t3, t4, t3)
    field.fp2Sub(t3, t3, t2)
    field.fp2Mul(isom.D, isom.D, t3)
    field.fp2Mul(t0, to.C, from.A)
    field.fp2Mul(t0, t0, isom.Nx)
    field.fp2Mul(t1, from.C, to.A)
    field.fp2Mul(t1, t1, isom.D)
    field.fp2Sub(isom.Nz, t0, t1)
    field.fp2Mul(t0, from.C, to.C)
    field.fp2Add(t1, t0, t0)
    field.fp2Add(t0, t0, t1)
    field.fp2Mul(isom.D, isom.D, t0)
    field.fp2Mul(isom.Nx, isom.Nx, t0)
    return Fp2.isZero(isom.Nx) | Fp2.isZero(isom.D)
    }

    static public func isoEval(field: GfField, P: EcPoint, isom: EcIsom) {
    let tmp: Fp2 = Fp2.zero()
    field.fp2Mul(P.x, P.x, isom.Nx)
    field.fp2Mul(tmp, P.z, isom.Nz)
    field.fp2Add(P.x, P.x, tmp)
    field.fp2Mul(P.z, P.z, isom.D)
    }

}