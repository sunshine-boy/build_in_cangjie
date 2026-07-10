// ProviderEACHelper.cj — 自动翻译
// 源: org.bouncycastle.eac.operator.jcajce.ProviderEACHelper
// 模块: bouncycastle::eac::operator::jcajce

use std::security

class ProviderEACHelper {

    public func createSignature(type: String): Signature {
    return Signature(type, provider.name)
    }

}