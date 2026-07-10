// MLKEMExtractor.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
// 模块: bouncycastle::pqc::crypto::mlkem

use bouncycastle::crypto::EncapsulatedSecretExtractor

class MLKEMExtractor {

    public func extractSecret(encapsulation: Array<Int8>): Array<Int8> {
    if (encapsulation.size != this.getEncapsulationLength())        {
            throw new IllegalArgumentException("encapsulation wrong length") {
    }
    return engine.kemDecrypt(privateKey, encapsulation)
    }

    public func getEncapsulationLength(): Int64 {
    return engine.getCipherTextBytes()
    }

}