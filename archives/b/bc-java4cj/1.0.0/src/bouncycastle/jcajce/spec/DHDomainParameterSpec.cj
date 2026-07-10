// DHDomainParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.DHDomainParameterSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::crypto::params::DHParameters
use bouncycastle::crypto::params::DHValidationParameters
use javax::crypto::spec::DHParameterSpec
use std::math

class for {

    public func getQ(): BigInt {
    return q
    }

    public func getJ(): BigInt {
    return j
    }

    public func getM(): Int64 {
    return m
    }

    public func getDomainParameters(): DHParameters {
    return new DHParameters(getP(), getG(), q, m, getL(), j, validationParameters)
    }

}