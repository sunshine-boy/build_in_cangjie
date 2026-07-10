// SLHDSAParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters
// 模块: bouncycastle::pqc::crypto::slhdsa

class SLHDSAParameters {

    public func getName(): String {
    return name
    }

    public func getType(): Int64 {
    return preHashDigest
    }

    public func getN(): Int64 {
    return engineProvider.getN()
    }

    public func isPreHash(): Bool {
    return preHashDigest != TYPE_PURE
    }

    public func get(): SLHDSAEngine {
    return new SLHDSAEngine.Sha2Engine(n, w, d, a, k, h)
    }

}