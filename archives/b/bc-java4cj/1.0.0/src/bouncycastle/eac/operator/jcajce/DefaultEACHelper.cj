// DefaultEACHelper.cj — 自动翻译
// 源: org.bouncycastle.eac.operator.jcajce.DefaultEACHelper
// 模块: bouncycastle::eac::operator::jcajce

use std::security

class DefaultEACHelper {

    public func createSignature(type: String): Signature {
    return Signature(type)
    }

}