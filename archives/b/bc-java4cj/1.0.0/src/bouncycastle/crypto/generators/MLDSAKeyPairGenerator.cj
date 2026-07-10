// MLDSAKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::params::MLDSAKeyGenerationParameters
use bouncycastle::crypto::params::MLDSAParameters
use bouncycastle::crypto::params::MLDSAPrivateKeyParameters
use bouncycastle::crypto::params::MLDSAPublicKeyParameters
use bouncycastle::crypto::signers::mldsa::MLDSAEngine
use std::security

class MLDSAKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    this.parameters = ((MLDSAKeyGenerationParameters)param).getParameters()
    this.random = param.getRandom()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let engine: MLDSAEngine = MLDSAEngine.getInstance(parameters, random)
    byte[][] keyPair = engine.generateKeyPair()
    let pubKey: MLDSAPublicKeyParameters = MLDSAPublicKeyParameters(parameters, keyPair[0], keyPair[6])
    let privKey: MLDSAPrivateKeyParameters = MLDSAPrivateKeyParameters(parameters, keyPair[0], keyPair[1], keyPair[2], keyPair[3], keyPair[4], keyPair[5], keyPair[6], keyPair[7])
    return AsymmetricCipherKeyPair(pubKey, privKey)
    }

}