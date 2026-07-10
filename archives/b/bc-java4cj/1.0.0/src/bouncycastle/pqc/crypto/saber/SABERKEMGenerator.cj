// SABERKEMGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.saber.SABERKEMGenerator
// 模块: bouncycastle::pqc::crypto::saber

use bouncycastle::crypto::EncapsulatedSecretGenerator
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::pqc::crypto::util::SecretWithEncapsulationImpl
use std::security

class SABERKEMGenerator {

    public func generateEncapsulated(recipientKey: AsymmetricKeyParameter): SecretWithEncapsulation {
    let key: SABERPublicKeyParameters = (recipientKey as SABERPublicKeyParameters)
    let engine: SABEREngine = key.getParameters().getEngine()
    let cipher_text: Array<Int8> = Array<Int8>(engine.getCipherTextSize())
    let sessionKey: Array<Int8> = Array<Int8>(engine.getSessionKeySize())
    engine.crypto_kem_enc(cipher_text, sessionKey, key.getPublicKey(), sr)
    return SecretWithEncapsulationImpl(sessionKey, cipher_text)
    }

}