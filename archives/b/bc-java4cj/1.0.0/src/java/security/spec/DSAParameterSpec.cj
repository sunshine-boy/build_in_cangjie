// DSAParameterSpec.cj — 自动翻译
// 源: java.security.spec.DSAParameterSpec
// 模块: java::security::spec

use std::math
use std::security

interface DSAParameterSpec {

    public func getG(): BigInt {
    return g
    }

    public func getP(): BigInt {
    return p
    }

    public func getQ(): BigInt {
    return q
    }

}