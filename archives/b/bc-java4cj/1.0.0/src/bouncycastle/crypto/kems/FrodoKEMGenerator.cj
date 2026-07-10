// FrodoKEMGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.kems.FrodoKEMGenerator
// 模块: bouncycastle::crypto::kems

use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::EncapsulatedSecretGenerator
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::kems::frodo::FrodoKEMEngine
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::FrodoKEMPublicKeyParameters
use bouncycastle::pqc::crypto::util::SecretWithEncapsulationImpl
use std::security

class FrodoKEMGenerator {

    public func generateEncapsulated(recipientKey: AsymmetricKeyParameter): SecretWithEncapsulation {
    let key: FrodoKEMPublicKeyParameters = (recipientKey as FrodoKEMPublicKeyParameters)
    let engine: FrodoKEMEngine = FrodoKEMEngine.getInstance(key.getParameters())
    let cipher_text: Array<Int8> = Array<Int8>(engine.getCipherTextSize())
    let sessionKey: Array<Int8> = Array<Int8>(engine.getSessionKeySize())
    engine.kem_enc(cipher_text, sessionKey, key.getPublicKey(), sr)
    return SecretWithEncapsulationImpl(sessionKey, cipher_text)
    }

}