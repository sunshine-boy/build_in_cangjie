// MLKEMKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::kems::mlkem::MLKEMEngine
use bouncycastle::crypto::params::MLKEMKeyGenerationParameters
use bouncycastle::crypto::params::MLKEMParameters
use bouncycastle::crypto::params::MLKEMPrivateKeyParameters
use bouncycastle::crypto::params::MLKEMPublicKeyParameters
use std::security

class MLKEMKeyPairGenerator {

    public func initialize(param: KeyGenerationParameters) {
    this.mlkemParams = ((MLKEMKeyGenerationParameters)param).getParameters()
    this.random = param.getRandom()
    }

    public func genKeyPair(): AsymmetricCipherKeyPair {
    let engine: MLKEMEngine = MLKEMEngine.getInstance(mlkemParams)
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