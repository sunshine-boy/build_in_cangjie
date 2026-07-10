// PicnicKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.picnic.PicnicKeyPairGenerator
// 模块: bouncycastle::pqc::legacy::picnic

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class PicnicKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    random = param.getRandom()
    parameters = ((PicnicKeyGenerationParameters) param).getParameters()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let engine: PicnicEngine = parameters.getEngine()
    let sk: Array<Int8> = Array<Int8>(engine.getSecretKeySize())
    let pk: Array<Int8> = Array<Int8>(engine.getPublicKeySize())
    engine.crypto_sign_keypair(pk, sk, random)
    let pubKey: PicnicPublicKeyParameters = PicnicPublicKeyParameters(parameters, pk)
    let privKey: PicnicPrivateKeyParameters = PicnicPrivateKeyParameters(parameters, sk)
    return AsymmetricCipherKeyPair(pubKey, privKey)
    }

}