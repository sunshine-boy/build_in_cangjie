// CipherKeyGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.CipherKeyGenerator
// 模块: bouncycastle::crypto

use bouncycastle::crypto::constraints::DefaultServiceProperties
use std::security

class for {

    public func init(param: KeyGenerationParameters) {
    this.random = param.getRandom()
    this.strength = (param.getStrength() + 7) / 8
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("SymKeyGen", param.getStrength()))
    }

    public func generateKey(): Array<Int8> {
    let key: Array<Int8> = Array<Int8>(strength)
    random.nextBytes(key)
    return key
    }

}