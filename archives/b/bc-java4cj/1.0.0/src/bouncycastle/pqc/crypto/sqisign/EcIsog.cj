// EcIsog.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.EcIsog
// 模块: bouncycastle::pqc::crypto::sqisign

class EcIsog {

    static public func xisog_2(field: GfField, kps: EcKps2, B: EcPoint, P: EcPoint) {
    field.fp2Sqr(B.x, P.x)
    field.fp2Sqr(B.z, P.z)
    field.fp2Sub(B.x, B.z, B.x)
    field.fp2Add(kps.K.x, P.x, P.z)
    field.fp2Sub(kps.K.z, P.x, P.z)
    }

    static public func xisog_2_singular(field: GfField, kps: EcKps2, B24: EcPoint, A24In: EcPoint) {
    let A24: EcPoint = A24In.copy()
    let t0: Fp2 = Fp2.zero()
    let four: Fp2 = Fp2.zero()
    Fp2.setSmall(four, 4)
    field.fp2Add(t0, A24.x, A24.x)
    field.fp2Sub(t0, t0, A24.z)
    field.fp2Add(t0, t0, t0)
    field.fp2Inv(A24.z)
    field.fp2Mul(t0, t0, A24.z)
    Fp2.copy(kps.K.x, t0)
    field.fp2Add(B24.x, t0, t0)
    field.fp2Sqr(t0, t0)
    field.fp2Sub(t0, t0, four)
    field.fp2Sqrt(t0)
    field.fp2Neg(kps.K.z, t0)
    field.fp2Add(B24.z, t0, t0)
    field.fp2Add(B24.x, B24.x, B24.z)
    field.fp2Add(B24.z, B24.z, B24.z)
    }

    static public func xisog_4(field: GfField, kps: EcKps4, B: EcPoint, P: EcPoint) {
    let K: Array<EcPoint> = kps.K
    field.fp2Sqr(K[0].x, P.x)
    field.fp2Sqr(K[0].z, P.z)
    field.fp2Add(K[1].x, K[0].z, K[0].x)
    field.fp2Sub(K[1].z, K[0].z, K[0].x)
    field.fp2Mul(B.x, K[1].x, K[1].z)
    field.fp2Sqr(B.z, K[0].z)
    // Constants for xeval_4
    r xeval_4        field.fp2Add(K[2].x, P.x, P.z)
    field.fp2Sub(K[1].x, P.x, P.z)
    field.fp2Add(K[0].x, K[0].z, K[0].z)
    field.fp2Add(K[0].x, K[0].x, K[0].x)
    }

    static public func xeval_2(field: GfField, R: Array<EcPoint>, Q: Array<EcPoint>, lenQ: Int64, kps: EcKps2) {
    let t0: Fp2 = Fp2.zero(), t1 = Fp2.zero(), t2 = Fp2.zero()
    for (j in 0..lenQ) {
        field.fp2Add(t0, Q[j].x, Q[j].z)
        field.fp2Sub(t1, Q[j].x, Q[j].z)
        field.fp2Mul(t2, kps.K.x, t1)
        field.fp2Mul(t1, kps.K.z, t0)
        field.fp2Add(t0, t2, t1)
        field.fp2Sub(t1, t2, t1)
        field.fp2Mul(R[j].x, Q[j].x, t0)
        field.fp2Mul(R[j].z, Q[j].z, t1)
    }
    }

    static public func xeval_2_singular(field: GfField, R: Array<EcPoint>, Q: Array<EcPoint>, lenQ: Int64, kps: EcKps2) {
    let t0: Fp2 = Fp2.zero(), t1 = Fp2.zero()
    for (i in 0..lenQ) {
        field.fp2Mul(t0, Q[i].x, Q[i].z)
        field.fp2Mul(t1, kps.K.x, Q[i].z)
        field.fp2Add(t1, t1, Q[i].x)
        field.fp2Mul(t1, t1, Q[i].x)
        field.fp2Sqr(R[i].x, Q[i].z)
        field.fp2Add(R[i].x, R[i].x, t1)
        field.fp2Mul(R[i].z, t0, kps.K.z)
    }
    }

    static public func xeval_4(field: GfField, R: Array<EcPoint>, Q: Array<EcPoint>, lenQ: Int64, kps: EcKps4) {
    let K: Array<EcPoint> = kps.K
    let t0: Fp2 = Fp2.zero(), t1 = Fp2.zero()
    for (i in 0..lenQ) {
        field.fp2Add(t0, Q[i].x, Q[i].z)
        field.fp2Sub(t1, Q[i].x, Q[i].z)
        field.fp2Mul(R[i].x, t0, K[1].x)
        field.fp2Mul(R[i].z, t1, K[2].x)
        field.fp2Mul(t0, t0, t1)
        field.fp2Mul(t0, t0, K[0].x)
        field.fp2Add(t1, R[i].x, R[i].z)
        field.fp2Sub(R[i].z, R[i].x, R[i].z)
        field.fp2Sqr(t1, t1)
        field.fp2Sqr(R[i].z, R[i].z)
        field.fp2Add(R[i].x, t0, t1)
        field.fp2Sub(t0, t0, R[i].z)
        field.fp2Mul(R[i].x, R[i].x, t1)
        field.fp2Mul(R[i].z, R[i].z, t0)
    }
    }

}