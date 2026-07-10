// RSAPrivateCrtKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters
// 模块: bouncycastle::crypto::params

use std::math

class RSAPrivateCrtKeyParameters {

    public func getPublicExponent(): BigInt {
    return e
    }

    public func getP(): BigInt {
    return p
    }

    public func getQ(): BigInt {
    return q
    }

    public func getDP(): BigInt {
    return dP
    }

    public func getDQ(): BigInt {
    return dQ
    }

    public func getQInv(): BigInt {
    return qInv
    }

}