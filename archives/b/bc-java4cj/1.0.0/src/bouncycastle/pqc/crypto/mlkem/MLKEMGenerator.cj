// MLKEMGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
// 模块: bouncycastle::pqc::crypto::mlkem

use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::EncapsulatedSecretGenerator
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::pqc::crypto::util::SecretWithEncapsulationImpl
use std::security

class MLKEMGenerator {

    public func generateEncapsulated(recipientKey: AsymmetricKeyParameter): SecretWithEncapsulation {
    let randBytes: Array<Int8> = Array<Int8>(MLKEMEngine.SymBytes)
    random.nextBytes(randBytes)
    return internalGenerateEncapsulated((MLKEMPublicKeyParameters)recipientKey, randBytes)
    }

    public func internalGenerateEncapsulated(recipientKey: AsymmetricKeyParameter, randBytes: Array<Int8>): SecretWithEncapsulation {
    return internalGenerateEncapsulated((MLKEMPublicKeyParameters)recipientKey, randBytes)
    }

}