// NTRUPlusKEMGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntruplus.NTRUPlusKEMGenerator
// 模块: bouncycastle::pqc::crypto::ntruplus

use bouncycastle::crypto::EncapsulatedSecretGenerator
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::pqc::crypto::util::SecretWithEncapsulationImpl
use std::security

class NTRUPlusKEMGenerator {

    public func generateEncapsulated(recipientKey: AsymmetricKeyParameter): SecretWithEncapsulation {
    let key: NTRUPlusPublicKeyParameters = (recipientKey as NTRUPlusPublicKeyParameters)
    let params: NTRUPlusParameters = key.getParameters()
    let ct: Array<Int8> = Array<Int8>(params.getCiphertextBytes())
    let ss: Array<Int8> = Array<Int8>(NTRUPlusEngine.SSBytes)
    let engine: NTRUPlusEngine = NTRUPlusEngine(params)
    let coins: Array<Int8> = Array<Int8>(params.getN() >> 3)
    sr.nextBytes(coins)
    engine.crypto_kem_enc_derand(ct, 0, ss,0, key.getEncoded(), 0, coins, 0)
    return SecretWithEncapsulationImpl(ss, ct)
    }

}