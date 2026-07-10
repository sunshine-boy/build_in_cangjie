// HSSKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.HSSKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters

class HSSKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    this.param = (HSSKeyGenerationParameters)param
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let privKey: HSSPrivateKeyParameters = HSS.generateHSSKeyPair(param)
    return new AsymmetricCipherKeyPair(privKey.getPublicKey(), privKey)
    }

}