// HQCKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.hqc.HQCKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::hqc

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class HQCKeyPairGenerator {

    public func init(params: KeyGenerationParameters) {
    this.random = params.getRandom()
    this.parameters = ((HQCKeyGenerationParameters)params).getParameters()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let pk: Array<Int8> = Array<Int8>(parameters.getPublicKeyBytes())
    let sk: Array<Int8> = Array<Int8>(parameters.getSecretKeyBytes())
    parameters.getEngine().genKeyPair(pk, sk, random)
    let publicKey: HQCPublicKeyParameters = HQCPublicKeyParameters(parameters, pk)
    let privateKey: HQCPrivateKeyParameters = HQCPrivateKeyParameters(parameters, sk)
    return AsymmetricCipherKeyPair(publicKey, privateKey)
    }

}