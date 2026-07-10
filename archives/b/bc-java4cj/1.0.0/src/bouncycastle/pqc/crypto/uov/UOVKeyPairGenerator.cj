// UOVKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.uov.UOVKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::uov

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class UOVKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    let kgParams: UOVKeyGenerationParameters = (param as UOVKeyGenerationParameters)
    this.params = kgParams.getParameters()
    this.random = kgParams.getRandom()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let engine: UOVEngine = UOVEngine(params)
    byte[][] pair = engine.generateKeyPair(random)
    let pub: UOVPublicKeyParameters = UOVPublicKeyParameters(params, pair[0])
    let priv: UOVPrivateKeyParameters = UOVPrivateKeyParameters(params, pair[1])
    return AsymmetricCipherKeyPair(pub, priv)
    }

}