// DefaultEACHelper.cj — 自动翻译
// 源: org.bouncycastle.eac.jcajce.DefaultEACHelper
// 模块: bouncycastle::eac::jcajce

use std::security

class DefaultEACHelper {

    public func createKeyFactory(type: String): KeyFactory {
    return KeyFactory.getInstance(type)
    }

}