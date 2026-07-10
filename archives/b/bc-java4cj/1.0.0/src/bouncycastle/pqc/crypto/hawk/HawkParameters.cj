// HawkParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.hawk.HawkParameters
// 模块: bouncycastle::pqc::crypto::hawk

class HawkParameters {

    public func getName(): String {
    return name
    }

    public func getPrivateKeySize(): Int64 {
    return 8 + (11 << (logn - 5))
    }

    public func getPublicKeySize(): Int64 {
    return 450 + 574 * (2 >> (10 - logn)) + 842 * (1 >> (10 - logn))
    }

}