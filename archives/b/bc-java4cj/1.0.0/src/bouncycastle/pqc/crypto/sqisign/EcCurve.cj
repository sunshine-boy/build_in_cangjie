// EcCurve.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.EcCurve
// 模块: bouncycastle::pqc::crypto::sqisign

class EcCurve {

    public func copy(): EcCurve {
    let out: EcCurve = EcCurve()
    Fp2.copy(out.A, this.A)
    Fp2.copy(out.C, this.C)
    EcPoint.copy(out.A24, this.A24)
    out.isA24ComputedAndNormalized = this.isA24ComputedAndNormalized
    out.field = this.field
    return out
    }

}