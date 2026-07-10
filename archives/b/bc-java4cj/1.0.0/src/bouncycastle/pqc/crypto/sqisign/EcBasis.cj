// EcBasis.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.EcBasis
// 模块: bouncycastle::pqc::crypto::sqisign

class EcBasis {

    static public func copy(dst: EcBasis, src: EcBasis) {
    EcPoint.copy(dst.P, src.P)
    EcPoint.copy(dst.Q, src.Q)
    EcPoint.copy(dst.PmQ, src.PmQ)
    }

}