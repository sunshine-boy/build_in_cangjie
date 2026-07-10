// FrodoKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.frodo.FrodoKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::frodo

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class FrodoKeyPairGenerator {

    public func initialize(param: KeyGenerationParameters) {
    this.frodoParams = (FrodoKeyGenerationParameters)param
    this.random = param.getRandom()
    this.n = this.frodoParams.getParameters().getN()
    this.D = this.frodoParams.getParameters().getD()
    this.B = this.frodoParams.getParameters().getB()
    }

    public func genKeyPair(): AsymmetricCipherKeyPair {
    let engine: FrodoEngine = frodoParams.getParameters().getEngine()
    let sk: Array<Int8> = Array<Int8>(engine.getPrivateKeySize())
    let pk: Array<Int8> = Array<Int8>(engine.getPublicKeySize())
    engine.kem_keypair(pk, sk, random)
    let pubKey: FrodoPublicKeyParameters = new FrodoPublicKeyParameters(frodoParams.getParameters(), pk)
    let privKey: FrodoPrivateKeyParameters = new FrodoPrivateKeyParameters(frodoParams.getParameters(), sk)
    return AsymmetricCipherKeyPair(pubKey, privKey)
    }

    public func init(param: KeyGenerationParameters) {
    this.initialize(param)
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    return genKeyPair()
    }

}