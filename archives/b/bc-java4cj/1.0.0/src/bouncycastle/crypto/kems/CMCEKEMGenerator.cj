// CMCEKEMGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.kems.CMCEKEMGenerator
// 模块: bouncycastle::crypto::kems

use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::EncapsulatedSecretGenerator
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::kems::cmce::CMCEEngine
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::CMCEPublicKeyParameters
use bouncycastle::pqc::crypto::util::SecretWithEncapsulationImpl
use std::security

class CMCEKEMGenerator {

    public func generateEncapsulated(recipientKey: AsymmetricKeyParameter): SecretWithEncapsulation {
    let key: CMCEPublicKeyParameters = (recipientKey as CMCEPublicKeyParameters)
    let engine: CMCEEngine = CMCEEngine.getInstance(key.getParameters())
    let cipher_text: Array<Int8> = Array<Int8>(engine.getCipherTextSize())
    let sessionKey: Array<Int8> = Array<Int8>(engine.getSessionKeySize())
    engine.kem_enc(cipher_text, sessionKey, key.getPublicKey(), sr)
    return SecretWithEncapsulationImpl(sessionKey, cipher_text)
    }

}