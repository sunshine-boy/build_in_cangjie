// FrodoKEMExtractor.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.frodo.FrodoKEMExtractor
// 模块: bouncycastle::pqc::crypto::frodo

use bouncycastle::crypto::EncapsulatedSecretExtractor

class FrodoKEMExtractor {

    public func initCipher(param: FrodoParameters) {
    engine = param.getEngine()
    }

    public func extractSecret(encapsulation: Array<Int8>): Array<Int8> {
    if (encapsulation.size != getEncapsulationLength())        {
            throw new IllegalArgumentException("encapsulation wrong length") {
    }
    let session_key: Array<Int8> = Array<Int8>(engine.getSessionKeySize())
    engine.kem_dec(session_key, encapsulation, ((FrodoPrivateKeyParameters)key).getPrivateKey())
    return session_key
    }

    public func getEncapsulationLength(): Int64 {
    return engine.getCipherTextSize()
    }

}