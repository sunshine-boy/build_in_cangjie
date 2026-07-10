// MLDSAParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.MLDSAParameters
// 模块: bouncycastle::crypto::params

class MLDSAParameters {

    public func isPreHash(): Bool {
    return preHashDigest != TYPE_PURE
    }

    public func getType(): Int64 {
    return preHashDigest
    }

    public func getK(): Int64 {
    return k
    }

    public func getName(): String {
    return name
    }

}