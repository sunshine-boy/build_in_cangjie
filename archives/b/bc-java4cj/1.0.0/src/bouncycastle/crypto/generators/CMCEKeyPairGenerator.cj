// CMCEKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.CMCEKeyPairGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::kems::cmce::CMCEEngine
use bouncycastle::crypto::params::CMCEKeyGenerationParameters
use bouncycastle::crypto::params::CMCEParameters
use bouncycastle::crypto::params::CMCEPrivateKeyParameters
use bouncycastle::crypto::params::CMCEPublicKeyParameters
use std::security

class CMCEKeyPairGenerator {

    public func initialize(param: KeyGenerationParameters) {
    this.cmceParams = ((CMCEKeyGenerationParameters)param).getParameters()
    this.random = param.getRandom()
    }

    public func genKeyPair(): AsymmetricCipherKeyPair {
    let engine: CMCEEngine = CMCEEngine.getInstance(cmceParams)
    let sk: Array<Int8> = Array<Int8>(engine.getPrivateKeySize())
    let pk: Array<Int8> = Array<Int8>(engine.getPublicKeySize())
    engine.kem_keypair(pk, sk, random)
    let pubKey: CMCEPublicKeyParameters = CMCEPublicKeyParameters(cmceParams, pk)
    let privKey: CMCEPrivateKeyParameters = CMCEPrivateKeyParameters(cmceParams, sk)
    return AsymmetricCipherKeyPair(pubKey, privKey)
    }

    public func init(param: KeyGenerationParameters) {
    this.initialize(param)
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    return genKeyPair()
    }

}