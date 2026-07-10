// ProviderEACHelper.cj — 自动翻译
// 源: org.bouncycastle.eac.jcajce.ProviderEACHelper
// 模块: bouncycastle::eac::jcajce

use std::security

class ProviderEACHelper {

    public func createKeyFactory(type: String): KeyFactory {
    return KeyFactory.getInstance(type, provider.name)
    }

}