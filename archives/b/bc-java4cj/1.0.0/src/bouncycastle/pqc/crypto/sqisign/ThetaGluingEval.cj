// ThetaGluingEval.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.ThetaGluingEval
// 模块: bouncycastle::pqc::crypto::sqisign

class ThetaGluingEval {

    static public func gluingEvalPoint(field: GfField, image: ThetaPoint, P: ThetaCoupleJacPoint, phi: ThetaGluing) {
    let addComp1: AddComponents = AddComponents()
    let addComp2: AddComponents = AddComponents()
    EcJac.toXzAddComponents(addComp1, P.P1, phi.xyK1_8.P1, phi.domain.E1)
    EcJac.toXzAddComponents(addComp2, P.P2, phi.xyK1_8.P2, phi.domain.E2)
    let T1: ThetaPoint = ThetaPoint()
    let T2: ThetaPoint = ThetaPoint()
    field.fp2Mul(T1.x, addComp1.u, addComp2.u)
    field.fp2Mul(T2.t, addComp1.v, addComp2.v)
    field.fp2Add(T1.x, T1.x, T2.t)
    field.fp2Mul(T1.y, addComp1.u, addComp2.w)
    field.fp2Mul(T1.z, addComp1.w, addComp2.u)
    field.fp2Mul(T1.t, addComp1.w, addComp2.w)
    field.fp2Add(T2.x, addComp1.u, addComp1.v)
    field.fp2Add(T2.y, addComp2.u, addComp2.v)
    field.fp2Mul(T2.x, T2.x, T2.y)
    field.fp2Sub(T2.x, T2.x, T1.x)
    field.fp2Mul(T2.y, addComp1.v, addComp2.w)
    field.fp2Mul(T2.z, addComp1.w, addComp2.v)
    Fp2.setZero(T2.t)
    ThetaIsogenyOps.applyIsomorphismGeneral(field, T1, phi.M, T1, true)
    ThetaIsogenyOps.applyIsomorphismGeneral(field, T2, phi.M, T2, false)
    ThetaOps.pointwiseSquare(field, T1, T1)
    ThetaOps.pointwiseSquare(field, T2, T2)
    field.fp2Sub(T1.x, T1.x, T2.x)
    field.fp2Sub(T1.y, T1.y, T2.y)
    field.fp2Sub(T1.z, T1.z, T2.z)
    field.fp2Sub(T1.t, T1.t, T2.t)
    ThetaOps.hadamard(field, T1, T1)
    // imageK1_8 = (x : x : y : y); its "inverse" pattern is (y : y : x : x).
    : x : x).        field.fp2Mul(image.x, T1.x, phi.imageK1_8.y);        field.fp2Mul(image.y, T1.y, phi.imageK1_8.y);        field.fp2Mul(image.z, T1.z, phi.imageK1_8.x);        field.fp2Mul(image.t, T1.t, phi.imageK1_8.x);        ThetaOps.hadamard(field, image, image)
    }

    static public func gluingEvalPointSpecialCase(field: GfField, image: ThetaPoint, P: ThetaCouplePoint, phi: ThetaGluing): Int64 {
    let T: ThetaPoint = ThetaPoint()
    ThetaIsogenyOps.baseChange(field, T, phi, P)
    ThetaOps.toSquaredTheta(field, T, T)
    if (Fp2.isZero(T.t) == 0) {
        return 0
    }
    field.fp2Mul(image.x, T.x, phi.precomputation.x)
    field.fp2Mul(image.y, T.y, phi.precomputation.y)
    field.fp2Mul(image.z, T.z, phi.precomputation.z)
    Fp2.setZero(image.t)
    ThetaOps.hadamard(field, image, image)
    return 1
    }

    static public func gluingEvalBasis(field: GfField, image1: ThetaPoint, image2: ThetaPoint, xyT1: ThetaCoupleJacPoint, xyT2: ThetaCoupleJacPoint, phi: ThetaGluing) {
    gluingEvalPoint(field, image1, xyT1, phi)
    gluingEvalPoint(field, image2, xyT2, phi)
    }

}