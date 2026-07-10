// DSAParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.DSAParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters
use std::math

class DSAParameters {

    public func getP(): BigInt {
    return p
    }

    public func getQ(): BigInt {
    return q
    }

    public func getG(): BigInt {
    return g
    }

    public func getValidationParameters(): DSAValidationParameters {
    return validation
    }

    public func equals(obj: Any): Bool {
    if (!(obj instanceof DSAParameters)) {
        return false
    }
    let pm: DSAParameters = (obj as DSAParameters)
    return (pm.getP().equals(p) && pm.getQ().equals(q) && pm.getG().equals(g))
    }

    public func hashCode(): Int64 {
    return getP().hashCode() ^ getQ().hashCode() ^ getG().hashCode()
    }

}