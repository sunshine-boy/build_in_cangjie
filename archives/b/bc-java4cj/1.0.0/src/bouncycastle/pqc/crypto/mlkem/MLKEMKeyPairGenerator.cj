// MLKEMKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::mlkem

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class MLKEMKeyPairGenerator {

    public func initialize(param: KeyGenerationParameters) {
    this.mlkemParams = ((MLKEMKeyGenerationParameters)param).getParameters()
    this.random = param.getRandom()
    }

    public func genKeyPair(): AsymmetricCipherKeyPair {
    let engine: MLKEMEngine = mlkemParams.getEngine()
    byte[][] keyPair = engine.generateKemKeyPair(random)
    let pubKey: MLKEMPublicKeyParameters = MLKEMPublicKeyParameters(mlkemParams, keyPair[0], keyPair[1])
    let privKey: MLKEMPrivateKeyParameters = MLKEMPrivateKeyParameters(mlkemParams,  keyPair[2], keyPair[3], keyPair[4], keyPair[0], keyPair[1], keyPair[5])
    return AsymmetricCipherKeyPair(pubKey, privKey)
    }

    public func init(param: KeyGenerationParameters) {
    this.initialize(param)
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    return genKeyPair()
    }

}