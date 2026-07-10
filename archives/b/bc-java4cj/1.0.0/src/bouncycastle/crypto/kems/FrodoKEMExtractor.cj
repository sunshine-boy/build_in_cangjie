// FrodoKEMExtractor.cj — 自动翻译
// 源: org.bouncycastle.crypto.kems.FrodoKEMExtractor
// 模块: bouncycastle::crypto::kems

use bouncycastle::crypto::EncapsulatedSecretExtractor
use bouncycastle::crypto::kems::frodo::FrodoKEMEngine
use bouncycastle::crypto::params::FrodoKEMPrivateKeyParameters

class FrodoKEMExtractor {

    public func extractSecret(encapsulation: Array<Int8>): Array<Int8> {
    if (encapsulation.size != getEncapsulationLength())        {
            throw new IllegalArgumentException("encapsulation wrong length") {
    }
    let session_key: Array<Int8> = Array<Int8>(engine.getSessionKeySize())
    engine.kem_dec(session_key, encapsulation, key.getPrivateKey())
    return session_key
    }

    public func getEncapsulationLength(): Int64 {
    return engine.getCipherTextSize()
    }

}