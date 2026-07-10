// HAETAEKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.haetae.HAETAEKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::haetae

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class HAETAEKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    this.p = ((HAETAEKeyGenerationParameters)param).getParameters()
    this.random = param.getRandom()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let engine: HAETAEEngine = HAETAEEngine(p)
    let pk: Array<Int8> = Array<Int8>(p.getPublicKeyBytes())
    let sk: Array<Int8> = Array<Int8>(p.getSecretKeyBytes())
    let seed: Array<Int8> = Array<Int8>(32)
    random.nextBytes(seed)
    engine.cryptoSignKeypairInternal(pk, sk, seed)
    return new AsymmetricCipherKeyPair(new HAETAEPublicKeyParameters(p, pk), new HAETAEPrivateKeyParameters(p, sk))
    }

}