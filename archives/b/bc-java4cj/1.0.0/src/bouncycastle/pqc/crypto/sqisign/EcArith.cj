// EcArith.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.EcArith
// 模块: bouncycastle::pqc::crypto::sqisign

class EcArith {

    static public func xDBL_E0(field: GfField, Q: EcPoint, P: EcPoint) {
    let t0: Fp2 = Fp2.zero(), t1 = Fp2.zero(), t2 = Fp2.zero()
    field.fp2Add(t0, P.x, P.z)
    field.fp2Sqr(t0, t0)
    field.fp2Sub(t1, P.x, P.z)
    field.fp2Sqr(t1, t1)
    field.fp2Sub(t2, t0, t1)
    field.fp2Add(t1, t1, t1)
    field.fp2Mul(Q.x, t0, t1)
    field.fp2Add(Q.z, t1, t2)
    field.fp2Mul(Q.z, Q.z, t2)
    }

    static public func xDBL(field: GfField, Q: EcPoint, P: EcPoint, AC: EcPoint) {
    let t0: Fp2 = Fp2.zero(), t1 = Fp2.zero(), t2 = Fp2.zero(), t3 = Fp2.zero()
    field.fp2Add(t0, P.x, P.z)
    field.fp2Sqr(t0, t0)
    field.fp2Sub(t1, P.x, P.z)
    field.fp2Sqr(t1, t1)
    field.fp2Sub(t2, t0, t1)
    field.fp2Add(t3, AC.z, AC.z)
    field.fp2Mul(t1, t1, t3)
    field.fp2Add(t1, t1, t1)
    field.fp2Mul(Q.x, t0, t1)
    field.fp2Add(t0, t3, AC.x)
    field.fp2Mul(t0, t0, t2)
    field.fp2Add(t0, t0, t1)
    field.fp2Mul(Q.z, t0, t2)
    }

    static public func xDBL_A24(field: GfField, Q: EcPoint, P: EcPoint, A24: EcPoint, a24Normalized: Bool) {
    let t0: Fp2 = Fp2.zero(), t1 = Fp2.zero(), t2 = Fp2.zero()
    field.fp2Add(t0, P.x, P.z)
    field.fp2Sqr(t0, t0)
    field.fp2Sub(t1, P.x, P.z)
    field.fp2Sqr(t1, t1)
    field.fp2Sub(t2, t0, t1)
    if (!a24Normalized)        {
            field.fp2Mul(t1, t1, A24.z) {
    }
    field.fp2Mul(Q.x, t0, t1)
    field.fp2Mul(t0, t2, A24.x)
    field.fp2Add(t0, t0, t1)
    field.fp2Mul(Q.z, t0, t2)
    }

    static public func xADD(field: GfField, R: EcPoint, P: EcPoint, Q: EcPoint, PQ: EcPoint) {
    let t0: Fp2 = Fp2.zero(), t1 = Fp2.zero(), t2 = Fp2.zero(), t3 = Fp2.zero()
    field.fp2Add(t0, P.x, P.z)
    field.fp2Sub(t1, P.x, P.z)
    field.fp2Add(t2, Q.x, Q.z)
    field.fp2Sub(t3, Q.x, Q.z)
    field.fp2Mul(t0, t0, t3)
    field.fp2Mul(t1, t1, t2)
    field.fp2Add(t2, t0, t1)
    field.fp2Sub(t3, t0, t1)
    field.fp2Sqr(t2, t2)
    field.fp2Sqr(t3, t3)
    field.fp2Mul(t2, PQ.z, t2)
    field.fp2Mul(R.z, PQ.x, t3)
    Fp2.copy(R.x, t2)
    }

    static public func xDBLADD(field: GfField, R: EcPoint, S: EcPoint, P: EcPoint, Q: EcPoint, PQ: EcPoint, A24: EcPoint, a24Normalized: Bool) {
    let t0: Fp2 = Fp2.zero(), t1 = Fp2.zero(), t2 = Fp2.zero()
    field.fp2Add(t0, P.x, P.z)
    field.fp2Sub(t1, P.x, P.z)
    field.fp2Sqr(R.x, t0)
    field.fp2Sub(t2, Q.x, Q.z)
    field.fp2Add(S.x, Q.x, Q.z)
    field.fp2Mul(t0, t0, t2)
    field.fp2Sqr(R.z, t1)
    field.fp2Mul(t1, t1, S.x)
    field.fp2Sub(t2, R.x, R.z)
    if (!a24Normalized)        {
            field.fp2Mul(R.z, R.z, A24.z) {
    }
    field.fp2Mul(R.x, R.x, R.z)
    field.fp2Mul(S.x, A24.x, t2)
    field.fp2Sub(S.z, t0, t1)
    field.fp2Add(R.z, R.z, S.x)
    field.fp2Add(S.x, t0, t1)
    field.fp2Mul(R.z, R.z, t2)
    field.fp2Sqr(S.z, S.z)
    field.fp2Sqr(S.x, S.x)
    field.fp2Mul(S.z, S.z, PQ.x)
    field.fp2Mul(S.x, S.x, PQ.z)
    }

}