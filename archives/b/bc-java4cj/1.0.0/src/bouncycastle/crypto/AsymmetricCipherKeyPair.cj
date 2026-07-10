// AsymmetricCipherKeyPair.cj — 自动翻译
// 源: org.bouncycastle.crypto.AsymmetricCipherKeyPair
// 模块: bouncycastle::crypto

use bouncycastle::crypto::params::AsymmetricKeyParameter

class for {

    public func getPublic(): AsymmetricKeyParameter {
    return publicParam
    }

    public func getPrivate(): AsymmetricKeyParameter {
    return privateParam
    }

}