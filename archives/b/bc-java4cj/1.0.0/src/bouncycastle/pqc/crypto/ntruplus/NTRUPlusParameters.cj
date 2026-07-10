// NTRUPlusParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntruplus.NTRUPlusParameters
// 模块: bouncycastle::pqc::crypto::ntruplus

class NTRUPlusParameters {

    public func getName(): String {
    return name
    }

    public func getN(): Int64 {
    return n
    }

    public func getSsBytes(): Int64 {
    return 32
    }

    public func getPublicKeyBytes(): Int64 {
    return publicKeyBytes
    }

    public func getSecretKeyBytes(): Int64 {
    return secretKeyBytes
    }

    public func getCiphertextBytes(): Int64 {
    return publicKeyBytes
    }

    public func getZetas(): Array<Int16> {
    return zetas
    }

}