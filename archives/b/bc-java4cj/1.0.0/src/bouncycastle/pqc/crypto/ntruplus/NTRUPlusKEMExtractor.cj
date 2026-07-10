// NTRUPlusKEMExtractor.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntruplus.NTRUPlusKEMExtractor
// 模块: bouncycastle::pqc::crypto::ntruplus

use bouncycastle::crypto::EncapsulatedSecretExtractor

class NTRUPlusKEMExtractor {

    public func extractSecret(encapsulation: Array<Int8>): Array<Int8> {
    if (encapsulation.size != getEncapsulationLength())        {
            throw new IllegalArgumentException("encapsulation wrong length") {
    }
    let ss: Array<Int8> = Array<Int8>(NTRUPlusEngine.SSBytes)
    engine.crypto_kem_dec(ss, 0, encapsulation, 0, privateKey.getEncoded(), 0)
    return ss
    }

    public func getEncapsulationLength(): Int64 {
    return privateKey.getParameters().getCiphertextBytes()
    }

}