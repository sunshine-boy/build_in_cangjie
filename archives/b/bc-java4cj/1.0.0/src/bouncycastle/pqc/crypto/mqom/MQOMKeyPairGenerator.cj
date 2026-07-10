// MQOMKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mqom.MQOMKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::mqom

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::pqc::crypto::mqom::MQOMEngine
use bouncycastle::pqc::crypto::mqom::MQOMKeyGenerationParameters
use bouncycastle::pqc::crypto::mqom::MQOMParameters
use bouncycastle::pqc::crypto::mqom::MQOMPrivateKeyParameters
use bouncycastle::pqc::crypto::mqom::MQOMPublicKeyParameters
use std::security

class MQOMKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    this.parameters = ((MQOMKeyGenerationParameters)param).getParameters()
    this.random = param.getRandom()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let engine: MQOMEngine = MQOMEngine.getInstance(parameters)
    let seedKey: Array<Int8> = Array<Int8>(2 * parameters.getSeedSize())
    random.nextBytes(seedKey)
    let pk: Array<Int8> = Array<Int8>(parameters.getPublicKeySize())
    let sk: Array<Int8> = Array<Int8>(parameters.getPrivateKeySize())
    engine.keyGen(seedKey, sk, pk)
    return new AsymmetricCipherKeyPair(            new MQOMPublicKeyParameters(parameters, pk),            new MQOMPrivateKeyParameters(parameters, sk))
    }

}