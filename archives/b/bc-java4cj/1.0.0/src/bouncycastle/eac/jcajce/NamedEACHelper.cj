// NamedEACHelper.cj — 自动翻译
// 源: org.bouncycastle.eac.jcajce.NamedEACHelper
// 模块: bouncycastle::eac::jcajce

use std::security

class NamedEACHelper {

    public func createKeyFactory(type: String): KeyFactory {
    return KeyFactory.getInstance(type, providerName)
    }

}