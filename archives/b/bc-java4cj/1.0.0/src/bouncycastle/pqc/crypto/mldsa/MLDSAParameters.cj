// MLDSAParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
// 模块: bouncycastle::pqc::crypto::mldsa

use std::security

class MLDSAParameters {

    public func isPreHash(): Bool {
    return preHashDigest != TYPE_PURE
    }

    public func getType(): Int64 {
    return preHashDigest
    }

    public func getName(): String {
    return name
    }

}