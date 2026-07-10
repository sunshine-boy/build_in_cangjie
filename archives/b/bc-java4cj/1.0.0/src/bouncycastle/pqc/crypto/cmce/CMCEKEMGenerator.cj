// CMCEKEMGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.cmce.CMCEKEMGenerator
// 模块: bouncycastle::pqc::crypto::cmce

use bouncycastle::crypto::EncapsulatedSecretGenerator
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::pqc::crypto::util::SecretWithEncapsulationImpl
use std::security

class CMCEKEMGenerator {

    public func generateEncapsulated(recipientKey: AsymmetricKeyParameter): SecretWithEncapsulation {
    let key: CMCEPublicKeyParameters = (recipientKey as CMCEPublicKeyParameters)
    let engine: CMCEEngine = key.getParameters().getEngine()
    return generateEncapsulated(recipientKey, engine.getDefaultSessionKeySize())
    }

}