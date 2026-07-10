// EcJac.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.EcJac
// 模块: bouncycastle::pqc::crypto::sqisign

class EcJac {

    static public func init(P: JacPoint) {
    Fp2.setZero(P.x)
    Fp2.setOne(P.y)
    Fp2.setZero(P.z)
    }

    static public func isEqual(field: GfField, P: JacPoint, Q: JacPoint): Int64 {
    let t0: Fp2 = Fp2.zero(), t1 = Fp2.zero(), t2 = Fp2.zero(), t3 = Fp2.zero()
    field.fp2Sqr(t0, Q.z)
    field.fp2Mul(t2, P.x, t0)
    // x1*z2^2
    field.fp2Sqr(t1, P.z)
    field.fp2Mul(t3, Q.x, t1)
    // x2*z1^2
    field.fp2Sub(t2, t2, t3)
    field.fp2Mul(t0, t0, Q.z)
    field.fp2Mul(t0, P.y, t0)
    // y1*z2^3
    field.fp2Mul(t1, t1, P.z)
    field.fp2Mul(t1, Q.y, t1)
    // y2*z1^3
    field.fp2Sub(t0, t0, t1)
    return Fp2.isZero(t0) & Fp2.isZero(t2)
    }

    static public func toXz(field: GfField, P: EcPoint, xyP: JacPoint) {
    Fp2.copy(P.x, xyP.x)
    Fp2.copy(P.z, xyP.z)
    field.fp2Sqr(P.z, P.z)
    // If (xyP) = (0:1:0), now P = (0 : 0); fix to (1 : 0).
    (1 : 0).        Fp2 one = Fp2.one()
    let c1: Int64 = Fp2.isZero(P.x)
    let c2: Int64 = Fp2.isZero(P.z)
    Fp2.select(P.x, P.x, one, c1 & c2)
    }

    static public func toWs(field: GfField, Q: JacPoint, t: Fp2, ao3: Fp2, P: JacPoint, curve: EcCurve) {
    let one: Fp = Fp()
    Fp.setOne(one)
    if (Fp2.isZero(curve.A) == 0)        {
            field.fpDiv3(ao3.re, curve.A.re);
            field.fpDiv3(ao3.im, curve.A.im);
            field.fp2Sqr(t, P.z);
            field.fp2Mul(Q.x, ao3, t);
            field.fp2Add(Q.x, Q.x, P.x);
            field.fp2Sqr(t, t);
            Fp2 a = Fp2.zero();
            field.fp2Mul(a, ao3, curve.A);
            field.fpSub(a.re, one, a.re);
            field.fpNeg(a.im, a.im);
            field.fp2Mul(t, t, a) {
    }
    else        {
            Fp2.copy(Q.x, P.x);
            field.fp2Sqr(t, P.z);
            field.fp2Sqr(t, t);
        }
    Fp2.copy(Q.y, P.y)
    Fp2.copy(Q.z, P.z)
    }

    static public func fromWs(field: GfField, Q: JacPoint, P: JacPoint, ao3: Fp2, curve: EcCurve) {
    let t: Fp2 = Fp2.zero()
    if (Fp2.isZero(curve.A) == 0)        {
            field.fp2Sqr(t, P.z);
            field.fp2Mul(t, t, ao3);
            field.fp2Sub(Q.x, P.x, t) {
    }
    else        {
            Fp2.copy(Q.x, P.x);
        }
    Fp2.copy(Q.y, P.y)
    Fp2.copy(Q.z, P.z)
    }

    static public func neg(field: GfField, Q: JacPoint, P: JacPoint) {
    Fp2.copy(Q.x, P.x)
    field.fp2Neg(Q.y, P.y)
    Fp2.copy(Q.z, P.z)
    }

    static public func dbl(field: GfField, Q: JacPoint, P: JacPoint, AC: EcCurve) {
    let t0: Fp2 = Fp2.zero(), t1 = Fp2.zero(), t2 = Fp2.zero(), t3 = Fp2.zero()
    let flag: Int64 = Fp2.isZero(P.x) & Fp2.isZero(P.z)
    field.fp2Sqr(t0, P.x)
    field.fp2Add(t1, t0, t0)
    field.fp2Add(t0, t0, t1)
    // t0 = 3x1^2
    field.fp2Sqr(t1, P.z)
    // t1 = z1^2
    field.fp2Mul(t2, P.x, AC.A)
    field.fp2Add(t2, t2, t2)
    // t2 = 2Ax1
    field.fp2Add(t2, t1, t2)
    // t2 = 2Ax1 + z1^2
    field.fp2Mul(t2, t1, t2)
    // t2 = z1^2(2Ax1 + z1^2)
    field.fp2Add(t2, t0, t2)
    // t2 = alpha
    field.fp2Mul(Q.z, P.y, P.z)
    field.fp2Add(Q.z, Q.z, Q.z)
    // z2 = 2y1z1
    field.fp2Sqr(t0, Q.z)
    field.fp2Mul(t0, t0, AC.A)
    // t0 = 4Ay1^2z1^2
    field.fp2Sqr(t1, P.y)
    field.fp2Add(t1, t1, t1)
    // t1 = 2y1^2
    field.fp2Add(t3, P.x, P.x)
    // t3 = 2x1
    field.fp2Mul(t3, t1, t3)
    // t3 = 4x1y1^2
    field.fp2Sqr(Q.x, t2)
    field.fp2Sub(Q.x, Q.x, t0)
    field.fp2Sub(Q.x, Q.x, t3)
    field.fp2Sub(Q.x, Q.x, t3)
    field.fp2Sub(Q.y, t3, Q.x)
    field.fp2Mul(Q.y, Q.y, t2)
    field.fp2Sqr(t1, t1)
    field.fp2Sub(Q.y, Q.y, t1)
    field.fp2Sub(Q.y, Q.y, t1)
    // Preserve identity: if P was (0:y:0), keep Q.x = P.x and Q.z = P.z.
    .z = P.z.        Fp2.select(Q.x, Q.x, P.x, -flag)
    Fp2.select(Q.z, Q.z, P.z, -flag)
    }

    static public func dblW(field: GfField, Q: JacPoint, u: Fp2, P: JacPoint, t: Fp2) {
    let flag: Int64 = Fp2.isZero(P.x) & Fp2.isZero(P.z)
    let xx: Fp2 = Fp2.zero(), c = Fp2.zero(), cc = Fp2.zero()
    let r: Fp2 = Fp2.zero(), s = Fp2.zero(), m = Fp2.zero()
    field.fp2Sqr(xx, P.x)
    field.fp2Sqr(c, P.y)
    field.fp2Add(c, c, c)
    field.fp2Sqr(cc, c)
    field.fp2Add(r, cc, cc)
    field.fp2Add(s, P.x, c)
    field.fp2Sqr(s, s)
    field.fp2Sub(s, s, xx)
    field.fp2Sub(s, s, cc)
    field.fp2Add(m, xx, xx)
    field.fp2Add(m, m, xx)
    field.fp2Add(m, m, t)
    field.fp2Sqr(Q.x, m)
    field.fp2Sub(Q.x, Q.x, s)
    field.fp2Sub(Q.x, Q.x, s)
    field.fp2Mul(Q.z, P.y, P.z)
    field.fp2Add(Q.z, Q.z, Q.z)
    field.fp2Sub(Q.y, s, Q.x)
    field.fp2Mul(Q.y, Q.y, m)
    field.fp2Sub(Q.y, Q.y, r)
    field.fp2Mul(u, t, r)
    field.fp2Add(u, u, u)
    Fp2.select(Q.x, Q.x, P.x, -flag)
    Fp2.select(Q.z, Q.z, P.z, -flag)
    }

    static public func selectPoint(Q: JacPoint, P1: JacPoint, P2: JacPoint, option: Int64) {
    Fp2.select(Q.x, P1.x, P2.x, option)
    Fp2.select(Q.y, P1.y, P2.y, option)
    Fp2.select(Q.z, P1.z, P2.z, option)
    }

    static public func add(field: GfField, R: JacPoint, P: JacPoint, Q: JacPoint, AC: EcCurve) {
    let t0: Fp2 = Fp2.zero(), t1 = Fp2.zero(), t2 = Fp2.zero(), t3 = Fp2.zero()
    let u1: Fp2 = Fp2.zero(), u2 = Fp2.zero(), v1 = Fp2.zero()
    let dx: Fp2 = Fp2.zero(), dy = Fp2.zero()
    let ctl1: Int64 = Fp2.isZero(P.z)
    let ctl2: Int64 = Fp2.isZero(Q.z)
    field.fp2Sqr(t0, P.z)
    field.fp2Sqr(t1, Q.z)
    field.fp2Mul(v1, t1, Q.z)
    field.fp2Mul(t2, t0, P.z)
    field.fp2Mul(v1, v1, P.y)
    field.fp2Mul(t2, t2, Q.y)
    field.fp2Sub(dy, t2, v1)
    field.fp2Mul(u2, t0, Q.x)
    field.fp2Mul(u1, t1, P.x)
    field.fp2Sub(dx, u2, u1)
    // Doubling-case dx, dy.
    e dx, dy.        field.fp2Add(t1, P.y, P.y)
    field.fp2Add(t2, AC.A, AC.A)
    field.fp2Mul(t2, t2, P.x)
    field.fp2Add(t2, t2, t0)
    field.fp2Mul(t2, t2, t0)
    field.fp2Sqr(t0, P.x)
    field.fp2Add(t2, t2, t0)
    field.fp2Add(t2, t2, t0)
    field.fp2Add(t2, t2, t0)
    field.fp2Mul(t2, t2, Q.z)
    let ctl: Int64 = Fp2.isZero(dx) & Fp2.isZero(dy)
    Fp2.select(dx, dx, t1, ctl)
    Fp2.select(dy, dy, t2, ctl)
    field.fp2Mul(t0, P.z, Q.z)
    field.fp2Sqr(t1, t0)
    field.fp2Sqr(t2, dx)
    field.fp2Sqr(t3, dy)
    field.fp2Mul(R.x, AC.A, t1)
    field.fp2Add(R.x, R.x, u1)
    field.fp2Add(R.x, R.x, u2)
    field.fp2Mul(R.x, R.x, t2)
    field.fp2Sub(R.x, t3, R.x)
    field.fp2Mul(R.y, u1, t2)
    field.fp2Sub(R.y, R.y, R.x)
    field.fp2Mul(R.y, R.y, dy)
    field.fp2Mul(t3, t2, dx)
    field.fp2Mul(t3, t3, v1)
    field.fp2Sub(R.y, R.y, t3)
    field.fp2Mul(R.z, dx, t0)
    // R = P if Q is ∞; R = Q if P is ∞.
    f P is ∞.        selectPoint(R, R, Q, ctl1)
    selectPoint(R, R, P, ctl2)
    }

    static public func toXzAddComponents(field: GfField, addComp: AddComponents, P: JacPoint, Q: JacPoint, AC: EcCurve) {
    let t0: Fp2 = Fp2.zero(), t1 = Fp2.zero(), t2 = Fp2.zero()
    let t3: Fp2 = Fp2.zero(), t4 = Fp2.zero(), t5 = Fp2.zero(), t6 = Fp2.zero()
    field.fp2Sqr(t0, P.z)
    field.fp2Sqr(t1, Q.z)
    field.fp2Mul(t2, P.x, t1)
    field.fp2Mul(t3, t0, Q.x)
    field.fp2Mul(t4, P.y, Q.z)
    field.fp2Mul(t4, t4, t1)
    field.fp2Mul(t5, P.z, Q.y)
    field.fp2Mul(t5, t5, t0)
    field.fp2Mul(t0, t0, t1)
    field.fp2Mul(t6, t4, t5)
    field.fp2Add(addComp.v, t6, t6)
    field.fp2Sqr(t4, t4)
    field.fp2Sqr(t5, t5)
    field.fp2Add(t4, t4, t5)
    field.fp2Add(t5, t2, t3)
    field.fp2Add(t6, t3, t3)
    field.fp2Sub(t6, t5, t6)
    field.fp2Sqr(t6, t6)
    field.fp2Mul(t1, AC.A, t0)
    field.fp2Add(t1, t5, t1)
    field.fp2Mul(t1, t1, t6)
    field.fp2Sub(addComp.u, t4, t1)
    field.fp2Mul(addComp.w, t6, t0)
    }

}