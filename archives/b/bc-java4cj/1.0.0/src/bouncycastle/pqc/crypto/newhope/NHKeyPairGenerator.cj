// NHKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.newhope.NHKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::newhope

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class NHKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    this.random = param.getRandom()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let pubData: Array<Int8> = Array<Int8>(NewHope.SENDA_BYTES)
    let secData: Array<Int16> = Array<Int16>(NewHope.POLY_SIZE)
    NewHope.keygen(random, pubData, secData)
    return new AsymmetricCipherKeyPair(new NHPublicKeyParameters(pubData), new NHPrivateKeyParameters(secData))
    }

}