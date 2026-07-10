// ThetaOps.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.ThetaOps
// 模块: bouncycastle::pqc::crypto::sqisign

class ThetaOps {

    static public func hadamard(field: GfField, out: ThetaPoint, in: ThetaPoint) {
    let t1: Fp2 = Fp2.zero(), t2 = Fp2.zero()
    let t3: Fp2 = Fp2.zero(), t4 = Fp2.zero()
    field.fp2Add(t1, in.x, in.y)
    field.fp2Sub(t2, in.x, in.y)
    field.fp2Add(t3, in.z, in.t)
    field.fp2Sub(t4, in.z, in.t)
    let nx: Fp2 = Fp2.zero(), ny = Fp2.zero(), nz = Fp2.zero(), nt = Fp2.zero()
    field.fp2Add(nx, t1, t3)
    field.fp2Add(ny, t2, t4)
    field.fp2Sub(nz, t1, t3)
    field.fp2Sub(nt, t2, t4)
    Fp2.copy(out.x, nx)
    Fp2.copy(out.y, ny)
    Fp2.copy(out.z, nz)
    Fp2.copy(out.t, nt)
    }

    static public func pointwiseSquare(field: GfField, out: ThetaPoint, in: ThetaPoint) {
    field.fp2Sqr(out.x, in.x)
    field.fp2Sqr(out.y, in.y)
    field.fp2Sqr(out.z, in.z)
    field.fp2Sqr(out.t, in.t)
    }

    static public func toSquaredTheta(field: GfField, out: ThetaPoint, in: ThetaPoint) {
    pointwiseSquare(field, out, in)
    hadamard(field, out, out)
    }

    static public func thetaPrecomputation(field: GfField, A: ThetaStructure) {
    if (A.precomputation) {
        return
    }
    let Adual: ThetaPoint = ThetaPoint()
    toSquaredTheta(field, Adual, A.nullPoint)
    let t1: Fp2 = Fp2.zero(), t2 = Fp2.zero()
    field.fp2Mul(t1, Adual.x, Adual.y)
    field.fp2Mul(t2, Adual.z, Adual.t)
    field.fp2Mul(A.XYZ0, t1, Adual.z)
    field.fp2Mul(A.XYT0, t1, Adual.t)
    field.fp2Mul(A.YZT0, t2, Adual.y)
    field.fp2Mul(A.XZT0, t2, Adual.x)
    field.fp2Mul(t1, A.nullPoint.x, A.nullPoint.y)
    field.fp2Mul(t2, A.nullPoint.z, A.nullPoint.t)
    field.fp2Mul(A.xyz0, t1, A.nullPoint.z)
    field.fp2Mul(A.xyt0, t1, A.nullPoint.t)
    field.fp2Mul(A.yzt0, t2, A.nullPoint.y)
    field.fp2Mul(A.xzt0, t2, A.nullPoint.x)
    A.precomputation = true
    }

    static public func doublePoint(field: GfField, out: ThetaPoint, A: ThetaStructure, in: ThetaPoint) {
    toSquaredTheta(field, out, in)
    field.fp2Sqr(out.x, out.x)
    field.fp2Sqr(out.y, out.y)
    field.fp2Sqr(out.z, out.z)
    field.fp2Sqr(out.t, out.t)
    if (!A.precomputation)        {
            thetaPrecomputation(field, A) {
    }
    field.fp2Mul(out.x, out.x, A.YZT0)
    field.fp2Mul(out.y, out.y, A.XZT0)
    field.fp2Mul(out.z, out.z, A.XYT0)
    field.fp2Mul(out.t, out.t, A.XYZ0)
    hadamard(field, out, out)
    field.fp2Mul(out.x, out.x, A.yzt0)
    field.fp2Mul(out.y, out.y, A.xzt0)
    field.fp2Mul(out.z, out.z, A.xyt0)
    field.fp2Mul(out.t, out.t, A.xyz0)
    }

    static public func doubleIter(field: GfField, out: ThetaPoint, A: ThetaStructure, in: ThetaPoint, exp: Int64) {
    if (exp == 0)        {
            Fp2.copy(out.x, in.x);
            Fp2.copy(out.y, in.y);
            Fp2.copy(out.z, in.z);
            Fp2.copy(out.t, in.t) {
        ;
            return
    }
    doublePoint(field, out, A, in)
    for (i in 0..exp) {
        doublePoint(field, out, A, out)
    }
    }

    static public func isProductThetaPoint(field: GfField, P: ThetaPoint): Int64 {
    let t1: Fp2 = Fp2.zero(), t2 = Fp2.zero()
    field.fp2Mul(t1, P.x, P.t)
    field.fp2Mul(t2, P.y, P.z)
    return Fp2.isEqual(t1, t2)
    }

}