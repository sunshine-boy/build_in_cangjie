// MLKEMExtractor.cj — 自动翻译
// 源: org.bouncycastle.crypto.kems.MLKEMExtractor
// 模块: bouncycastle::crypto::kems

use bouncycastle::crypto::EncapsulatedSecretExtractor
use bouncycastle::crypto::kems::mlkem::MLKEMEngine
use bouncycastle::crypto::params::MLKEMPrivateKeyParameters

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