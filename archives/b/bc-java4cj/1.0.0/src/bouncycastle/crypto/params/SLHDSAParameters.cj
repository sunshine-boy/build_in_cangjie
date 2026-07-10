// SLHDSAParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.SLHDSAParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::signers::slhdsa::SLHDSAEngine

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

    public func getEngine(): SLHDSAEngine {
    return engineProvider.get()
    }

    public func isPreHash(): Bool {
    return preHashDigest != TYPE_PURE
    }

    public func get(): SLHDSAEngine {
    return new SLHDSAEngine.Sha2Engine(n, w, d, a, k, h)
    }

}