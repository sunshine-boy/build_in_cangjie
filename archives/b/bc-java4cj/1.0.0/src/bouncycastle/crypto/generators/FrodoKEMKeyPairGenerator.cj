// FrodoKEMKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.FrodoKEMKeyPairGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::kems::frodo::FrodoKEMEngine
use bouncycastle::crypto::params::FrodoKEMKeyGenerationParameters
use bouncycastle::crypto::params::FrodoKEMParameters
use bouncycastle::crypto::params::FrodoKEMPrivateKeyParameters
use bouncycastle::crypto::params::FrodoKEMPublicKeyParameters
use std::security

class FrodoKEMKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    this.frodoParams = ((FrodoKEMKeyGenerationParameters)param).getParameters()
    this.random = param.getRandom()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let engine: FrodoKEMEngine = FrodoKEMEngine.getInstance(frodoParams)
    let sk: Array<Int8> = Array<Int8>(engine.getPrivateKeySize())
    let pk: Array<Int8> = Array<Int8>(engine.getPublicKeySize())
    engine.kem_keypair(pk, sk, random)
    let pubKey: FrodoKEMPublicKeyParameters = FrodoKEMPublicKeyParameters(frodoParams, pk)
    let privKey: FrodoKEMPrivateKeyParameters = FrodoKEMPrivateKeyParameters(frodoParams, sk)
    return AsymmetricCipherKeyPair(pubKey, privKey)
    }

}