// LMSKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.LMSKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class LMSKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    this.param = (LMSKeyGenerationParameters)param
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let source: SecureRandom = param.getRandom()
    let I: Array<Int8> = Array<Int8>(16)
    source.nextBytes(I)
    let sigParameter: LMSigParameters = param.getParameters().getLMSigParam()
    let rootSecret: Array<Int8> = Array<Int8>(sigParameter.getM())
    source.nextBytes(rootSecret)
    let privKey: LMSPrivateKeyParameters = LMS.generateKeys(sigParameter, param.getParameters().getLMOTSParam(), 0, I, rootSecret)
    return new AsymmetricCipherKeyPair(privKey.getPublicKey(), privKey)
    }

}