// EcBasisOps.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.EcBasisOps
// 模块: bouncycastle::pqc::crypto::sqisign

class once {

    static public func recoverY(field: GfField, y: Fp2, Px: Fp2, curve: EcCurve): Int64 {
    let t0: Fp2 = Fp2.zero()
    field.fp2Sqr(t0, Px)
    field.fp2Mul(y, t0, curve.A)
    // A·x²
    field.fp2Add(y, y, Px)
    // A·x² + x
    field.fp2Mul(t0, t0, Px)
    field.fp2Add(y, y, t0)
    // x³ + A·x² + x
    return field.fp2SqrtVerify(y)
    }

    static public func differencePoint(field: GfField, PQ: EcPoint, P: EcPoint, Q: EcPoint, curve: EcCurve) {
    let Bxx: Fp2 = Fp2.zero(), Bxz = Fp2.zero(), Bzz = Fp2.zero()
    let t0: Fp2 = Fp2.zero(), t1 = Fp2.zero()
    field.fp2Mul(t0, P.x, Q.x)
    field.fp2Mul(t1, P.z, Q.z)
    field.fp2Sub(Bxx, t0, t1)
    field.fp2Sqr(Bxx, Bxx)
    field.fp2Mul(Bxx, Bxx, curve.C)
    field.fp2Add(Bxz, t0, t1)
    field.fp2Mul(t0, P.x, Q.z)
    field.fp2Mul(t1, P.z, Q.x)
    field.fp2Add(Bzz, t0, t1)
    field.fp2Mul(Bxz, Bxz, Bzz)
    field.fp2Sub(Bzz, t0, t1)
    field.fp2Sqr(Bzz, Bzz)
    field.fp2Mul(Bzz, Bzz, curve.C)
    field.fp2Mul(Bxz, Bxz, curve.C)
    field.fp2Mul(t0, t0, t1)
    field.fp2Mul(t0, t0, curve.A)
    field.fp2Add(t0, t0, t0)
    field.fp2Add(Bxz, Bxz, t0)
    // Normalize by C·C̄²·(P.z)̄²·(Q.z)̄²  — bar = Frobenius conjugate.
    // The conjugate of (re + im·i) is (re - im·i): keep re, negate im.
    onjugate.gate im.        Fp.copy(t0.re, curve.C.re)
    field.fpNeg(t0.im, curve.C.im)
    field.fp2Sqr(t0, t0)
    field.fp2Mul(t0, t0, curve.C)
    Fp.copy(t1.re, P.z.re)
    field.fpNeg(t1.im, P.z.im)
    field.fp2Sqr(t1, t1)
    field.fp2Mul(t0, t0, t1)
    Fp.copy(t1.re, Q.z.re)
    field.fpNeg(t1.im, Q.z.im)
    field.fp2Sqr(t1, t1)
    field.fp2Mul(t0, t0, t1)
    field.fp2Mul(Bxx, Bxx, t0)
    field.fp2Mul(Bxz, Bxz, t0)
    field.fp2Mul(Bzz, Bzz, t0)
    // Solve the quadratic: t0 = Bxz² - Bxx·Bzz; PQ.x = Bxz + sqrt(t0); PQ.z = Bzz.
    .z = Bzz.        field.fp2Sqr(t0, Bxz)
    field.fp2Mul(t1, Bxx, Bzz)
    field.fp2Sub(t0, t0, t1)
    field.fp2Sqrt(t0)
    field.fp2Add(PQ.x, Bxz, t0)
    Fp2.copy(PQ.z, Bzz)
    }

    static public func liftBasisNormalized(field: GfField, P: JacPoint, Q: JacPoint, B: EcBasis, E: EcCurve): Int64 {
    Fp2.copy(P.x, B.P.x)
    Fp2.copy(Q.x, B.Q.x)
    Fp2.copy(Q.z, B.Q.z)
    Fp2.setOne(P.z)
    let ret: Int64 = recoverY(field, P.y, P.x, E)
    let v1: Fp2 = Fp2.zero(), v2 = Fp2.zero(), v3 = Fp2.zero(), v4 = Fp2.zero()
    field.fp2Mul(v1, P.x, Q.z)
    field.fp2Add(v2, Q.x, v1)
    field.fp2Sub(v3, Q.x, v1)
    field.fp2Sqr(v3, v3)
    field.fp2Mul(v3, v3, B.PmQ.x)
    field.fp2Add(v1, E.A, E.A)
    field.fp2Mul(v1, v1, Q.z)
    field.fp2Add(v2, v2, v1)
    field.fp2Mul(v4, P.x, Q.x)
    field.fp2Add(v4, v4, Q.z)
    field.fp2Mul(v2, v2, v4)
    field.fp2Mul(v1, v1, Q.z)
    field.fp2Sub(v2, v2, v1)
    field.fp2Mul(v2, v2, B.PmQ.z)
    field.fp2Sub(Q.y, v3, v2)
    field.fp2Add(v1, P.y, P.y)
    field.fp2Mul(v1, v1, Q.z)
    field.fp2Mul(v1, v1, B.PmQ.z)
    field.fp2Mul(Q.x, Q.x, v1)
    field.fp2Mul(Q.z, Q.z, v1)
    field.fp2Sqr(v1, Q.z)
    field.fp2Mul(Q.y, Q.y, v1)
    field.fp2Mul(Q.x, Q.x, Q.z)
    return ret
    }

    static public func liftBasis(field: GfField, P: JacPoint, Q: JacPoint, B: EcBasis, E: EcCurve): Int64 {
    let inverses: Array<Fp2> = [B.P.z.copy(), E.C.copy()]
    field.fp2BatchedInv(inverses, 2)
    Fp2.setOne(B.P.z)
    Fp2.setOne(E.C)
    field.fp2Mul(B.P.x, B.P.x, inverses[0])
    field.fp2Mul(E.A, E.A, inverses[1])
    return liftBasisNormalized(field, P, Q, B, E)
    }

    static public func isOnCurve(field: GfField, x: Fp2, curve: EcCurve): Int64 {
    let t0: Fp2 = Fp2.zero()
    field.fp2Add(t0, x, curve.A)
    field.fp2Mul(t0, t0, x)
    field.fp2AddOne(t0, t0)
    field.fp2Mul(t0, t0, x)
    return field.fp2IsSquare(t0)
    }

    static public func findNqrFactor(field: GfField, x: Fp2, curve: EcCurve, start: Int64): Int64 {
    let tmp: Fp = Fp()
    let qrB: Bool = true
    let n: Int64 = start
    let z: Fp2 = Fp2.zero()
    let t0: Fp2 = Fp2.zero()
    let t1: Fp2 = Fp2.zero()
    var found: Bool
    while (true) {
        if (!(qrB)
            {
                Fp.setSmall(tmp, (long)n * n + 1L);
                qrB = field.fpIsSquare(tmp) != 0;
                n++;
            }
            // b = n - 1; z = 1 + i·b; t0 = i·b
            Fp b = new Fp();
            Fp.setSmall(b, n - 1);
            Fp2.setZero(t0);
            Fp2.setOne(z);
            Fp.copy(z.im, b);
            Fp.copy(t0.im, b);

            // A²·(z - 1) - z²
            field.fp2Sqr(t1, curve.A);
            field.fp2Mul(t0, t0, t1);
            field.fp2Sqr(t1, z);
            field.fp2Sub(t0, t0, t1);
            found = field.fp2IsSquare(t0) == 0;

            qrB = true;
        }        while (!found)) {
            break
        }
    }
    // x = -A / (1 + i·b)
    (1 + i·b)        Fp2.copy(x, z)
    field.fp2Inv(x)
    field.fp2Mul(x, x, curve.A)
    field.fp2Neg(x, x)
    return (if(n <= 128) { n - 1 } else { 0 })
    }

    static public func findNaXCoord(field: GfField, x: Fp2, curve: EcCurve, start: Int64): Int64 {
    let n: Int64 = start
    if (n == 1)        {
            Fp2.copy(x, curve.A) {
    }
    else        {
            field.fp2MulSmall(x, curve.A, n);
        }        while (isOnCurve(field, x, curve) == 0)        {
            field.fp2Add(x, x, curve.A);
            n++;
        }
    return (if(n < 128) { n } else { 0 })
    }

}