// RSAMultiPrimePrivateCrtKeySpec.cj — 自动翻译
// 源: java.security.spec.RSAMultiPrimePrivateCrtKeySpec
// 模块: java::security::spec

use std::math

class specifies {

    public func getPublicExponent(): BigInt {
    return publicExponent
    }

    public func getPrimeP(): BigInt {
    return primeP
    }

    public func getPrimeQ(): BigInt {
    return primeQ
    }

    public func getPrimeExponentP(): BigInt {
    return primeExponentP
    }

    public func getPrimeExponentQ(): BigInt {
    return primeExponentQ
    }

    public func getCrtCoefficient(): BigInt {
    return crtCoefficient
    }

    public func getOtherPrimeInfo(): Array<RSAOtherPrimeInfo> {
    if (otherPrimeInfo != null )		{
			return (RSAOtherPrimeInfo[])otherPrimeInfo.clone() {
    }
    return null
    }

}