// NamedEACHelper.cj — 自动翻译
// 源: org.bouncycastle.eac.operator.jcajce.NamedEACHelper
// 模块: bouncycastle::eac::operator::jcajce

use std::security

class NamedEACHelper {

    public func createSignature(type: String): Signature {
    return Signature(type, providerName)
    }

}