// HQCParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.hqc.HQCParameters
// 模块: bouncycastle::pqc::crypto::hqc

use bouncycastle::pqc::crypto::KEMParameters

class HQCParameters {

    public func getEncapsulationLength(): Int64 {
    return engine.getCipherTextBytes()
    }

    public func getSessionKeySize(): Int64 {
    return 32 * 8
    }

    public func getName(): String {
    return name
    }

    public func getPublicKeyBytes(): Int64 {
    return publicKeyBytes
    }

    public func getSecretKeyBytes(): Int64 {
    return secretKeyBytes
    }

    public func getSecretLength(): Int64 {
    return HQCEngine.SHARED_SECRET_BYTES
    }

}