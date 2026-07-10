// SQIsignParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.SQIsignParameters
// 模块: bouncycastle::pqc::crypto::sqisign

class SQIsignParameters {

    public func getName(): String {
    return name
    }

    public func getPublicKeyLength(): Int64 {
    return publicKeyBytes
    }

    public func getPrivateKeyLength(): Int64 {
    return secretKeyBytes
    }

    public func getSignatureLength(): Int64 {
    return signatureBytes
    }

}