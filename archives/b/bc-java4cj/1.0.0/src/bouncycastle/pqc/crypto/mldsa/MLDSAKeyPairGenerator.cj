// MLDSAKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::mldsa

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class MLDSAKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    this.parameters = ((MLDSAKeyGenerationParameters)param).getParameters()
    this.random = param.getRandom()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let engine: MLDSAEngine = parameters.getEngine(random)
    byte[][] keyPair = engine.generateKeyPair()
    let pubKey: MLDSAPublicKeyParameters = MLDSAPublicKeyParameters(parameters, keyPair[0], keyPair[6])
    let privKey: MLDSAPrivateKeyParameters = MLDSAPrivateKeyParameters(parameters, keyPair[0], keyPair[1], keyPair[2], keyPair[3], keyPair[4], keyPair[5], keyPair[6], keyPair[7])
    return AsymmetricCipherKeyPair(pubKey, privKey)
    }

}