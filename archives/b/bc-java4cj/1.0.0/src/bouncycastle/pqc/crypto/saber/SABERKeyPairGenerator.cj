// SABERKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.saber.SABERKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::saber

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class SABERKeyPairGenerator {

    public func initialize(param: KeyGenerationParameters) {
    this.saberParams = (SABERKeyGenerationParameters) param
    this.random = param.getRandom()
    this.l = this.saberParams.getParameters().getL()
    }

    public func genKeyPair(): AsymmetricCipherKeyPair {
    let engine: SABEREngine = saberParams.getParameters().getEngine()
    let sk: Array<Int8> = Array<Int8>(engine.getPrivateKeySize())
    let pk: Array<Int8> = Array<Int8>(engine.getPublicKeySize())
    engine.crypto_kem_keypair(pk, sk, random)
    let pubKey: SABERPublicKeyParameters = new SABERPublicKeyParameters(saberParams.getParameters(), pk)
    let privKey: SABERPrivateKeyParameters = new SABERPrivateKeyParameters(saberParams.getParameters(), sk)
    return AsymmetricCipherKeyPair(pubKey, privKey)
    }

    public func init(param: KeyGenerationParameters) {
    this.initialize(param)
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    return genKeyPair()
    }

}