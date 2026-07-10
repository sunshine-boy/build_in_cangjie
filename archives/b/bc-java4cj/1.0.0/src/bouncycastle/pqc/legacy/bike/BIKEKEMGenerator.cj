// BIKEKEMGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.bike.BIKEKEMGenerator
// 模块: bouncycastle::pqc::legacy::bike

use bouncycastle::crypto::EncapsulatedSecretGenerator
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::pqc::crypto::util::SecretWithEncapsulationImpl
use bouncycastle::util::Arrays
use std::security

class BIKEKEMGenerator {

    public func generateEncapsulated(recipientKey: AsymmetricKeyParameter): SecretWithEncapsulation {
    let key: BIKEPublicKeyParameters = (recipientKey as BIKEPublicKeyParameters)
    let engine: BIKEEngine = key.getParameters().getEngine()
    let K: Array<Int8> = Array<Int8>(key.getParameters().getLByte())
    let c0: Array<Int8> = Array<Int8>(key.getParameters().getRByte())
    let c1: Array<Int8> = Array<Int8>(key.getParameters().getLByte())
    let h: Array<Int8> = key.publicKey
    engine.encaps(c0, c1, K, h, this.sr)
    let cipherText: Array<Int8> = Arrays.concatenate(c0, c1)
    return new SecretWithEncapsulationImpl(Arrays.copyOfRange(K, 0, key.getParameters().getSessionKeySize() / 8), cipherText)
    }

}