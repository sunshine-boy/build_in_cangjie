// FrodoKEMGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.frodo.FrodoKEMGenerator
// 模块: bouncycastle::pqc::crypto::frodo

use bouncycastle::crypto::EncapsulatedSecretGenerator
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::pqc::crypto::util::SecretWithEncapsulationImpl
use std::security

class FrodoKEMGenerator {

    public func generateEncapsulated(recipientKey: AsymmetricKeyParameter): SecretWithEncapsulation {
    let key: FrodoPublicKeyParameters = (recipientKey as FrodoPublicKeyParameters)
    let engine: FrodoEngine = key.getParameters().getEngine()
    let cipher_text: Array<Int8> = Array<Int8>(engine.getCipherTextSize())
    let sessionKey: Array<Int8> = Array<Int8>(engine.getSessionKeySize())
    engine.kem_enc(cipher_text, sessionKey, key.getPublicKey(), sr)
    return SecretWithEncapsulationImpl(sessionKey, cipher_text)
    }

}