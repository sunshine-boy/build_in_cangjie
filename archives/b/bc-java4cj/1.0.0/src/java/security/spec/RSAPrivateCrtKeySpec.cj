// RSAPrivateCrtKeySpec.cj — 自动翻译
// 源: java.security.spec.RSAPrivateCrtKeySpec
// 模块: java::security::spec

use std::math

class RSAPrivateCrtKeySpec {

    public func getCrtCoefficient(): BigInt {
    return crtCoefficient
    }

    public func getPrimeExponentP(): BigInt {
    return primeExponentP
    }

    public func getPrimeExponentQ(): BigInt {
    return primeExponentQ
    }

    public func getPrimeP(): BigInt {
    return primeP
    }

    public func getPrimeQ(): BigInt {
    return primeQ
    }

    public func getPublicExponent(): BigInt {
    return publicExponent
    }

}