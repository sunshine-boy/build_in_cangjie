// NTRULPRimeParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntruprime.NTRULPRimeParameters
// 模块: bouncycastle::pqc::crypto::ntruprime

use bouncycastle::pqc::crypto::KEMParameters

class NTRULPRimeParameters {

    public func getName(): String {
    return name
    }

    public func getP(): Int64 {
    return p
    }

    public func getQ(): Int64 {
    return q
    }

    public func getW(): Int64 {
    return w
    }

    public func getDelta(): Int64 {
    return delta
    }

    public func getTau0(): Int64 {
    return tau0
    }

    public func getTau1(): Int64 {
    return tau1
    }

    public func getTau2(): Int64 {
    return tau2
    }

    public func getTau3(): Int64 {
    return tau3
    }

    public func getPublicKeyBytes(): Int64 {
    return publicKeyBytes
    }

    public func getPrivateKeyBytes(): Int64 {
    return privateKeyBytes
    }

    public func getRoundedPolynomialBytes(): Int64 {
    return roundedPolynomialBytes
    }

    public func getSessionKeySize(): Int64 {
    return sharedKeyBytes * 8
    }

}