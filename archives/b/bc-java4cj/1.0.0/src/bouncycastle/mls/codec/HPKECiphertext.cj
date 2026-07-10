// HPKECiphertext.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.HPKECiphertext
// 模块: bouncycastle::mls::codec

use std::io

class HPKECiphertext {

    public func getKemOutput(): Array<Int8> {
    return kem_output
    }

    public func getCiphertext(): Array<Int8> {
    return ciphertext
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.writeOpaque(kem_output)
    stream.writeOpaque(ciphertext)
    }

}