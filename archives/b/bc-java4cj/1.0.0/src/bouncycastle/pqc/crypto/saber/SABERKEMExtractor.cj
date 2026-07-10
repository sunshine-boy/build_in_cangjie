// SABERKEMExtractor.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.saber.SABERKEMExtractor
// 模块: bouncycastle::pqc::crypto::saber

use bouncycastle::crypto::EncapsulatedSecretExtractor

class SABERKEMExtractor {

    public func initCipher(param: SABERParameters) {
    engine = param.getEngine()
    }

    public func extractSecret(encapsulation: Array<Int8>): Array<Int8> {
    if (encapsulation.size != getEncapsulationLength())        {
            throw new IllegalArgumentException("encapsulation wrong length") {
    }
    let session_key: Array<Int8> = Array<Int8>(engine.getSessionKeySize())
    engine.crypto_kem_dec(session_key, encapsulation, ((SABERPrivateKeyParameters)key).getPrivateKey())
    return session_key
    }

    public func getEncapsulationLength(): Int64 {
    return engine.getCipherTextSize()
    }

}