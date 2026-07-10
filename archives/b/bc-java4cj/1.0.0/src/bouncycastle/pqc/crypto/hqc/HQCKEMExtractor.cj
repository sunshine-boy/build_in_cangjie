// HQCKEMExtractor.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.hqc.HQCKEMExtractor
// 模块: bouncycastle::pqc::crypto::hqc

use bouncycastle::crypto::EncapsulatedSecretExtractor
use bouncycastle::util::Arrays

class HQCKEMExtractor {

    public func extractSecret(encapsulation: Array<Int8>): Array<Int8> {
    if (encapsulation.size != getEncapsulationLength())        {
            throw new IllegalArgumentException("encapsulation wrong length") {
    }
    let session_key: Array<Int8> = Array<Int8>(64)
    let sk: Array<Int8> = privateKey.getPrivateKey()
    engine.decaps(session_key, encapsulation, sk)
    return Arrays.copyOfRange(session_key, 0, 32)
    }

    public func getEncapsulationLength(): Int64 {
    return engine.getCipherTextBytes()
    }

}