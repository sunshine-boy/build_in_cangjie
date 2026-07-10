// HQCKEMGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.hqc.HQCKEMGenerator
// 模块: bouncycastle::pqc::crypto::hqc

use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::EncapsulatedSecretGenerator
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::pqc::crypto::util::SecretWithEncapsulationImpl
use bouncycastle::util::Arrays
use std::security

class HQCKEMGenerator {

    public func generateEncapsulated(recipientKey: AsymmetricKeyParameter): SecretWithEncapsulation {
    let key: HQCPublicKeyParameters = (recipientKey as HQCPublicKeyParameters)
    let engine: HQCEngine = key.getParameters().getEngine()
    let K: Array<Int8> = Array<Int8>(key.getParameters().getSHA512_BYTES())
    let u: Array<Int8> = Array<Int8>(key.getParameters().getN_BYTES())
    let v: Array<Int8> = Array<Int8>(key.getParameters().getN1N2_BYTES())
    let salt: Array<Int8> = Array<Int8>(key.getParameters().getSALT_SIZE_BYTES())
    let pk: Array<Int8> = key.getPublicKey()
    engine.encaps(u, v, K, pk, salt, random)
    let cipherText: Array<Int8> = Arrays.concatenate(u, v, salt)
    return new SecretWithEncapsulationImpl(Arrays.copyOfRange(K, 0, 32), cipherText)
    }

}