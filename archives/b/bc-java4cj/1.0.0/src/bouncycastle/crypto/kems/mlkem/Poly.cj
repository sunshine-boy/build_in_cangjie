// Poly.cj — 自动翻译
// 源: org.bouncycastle.crypto.kems.mlkem.Poly
// 模块: bouncycastle::crypto::kems::mlkem

use bouncycastle::crypto::Xof

class Poly {

    static public func prf(xof: Xof, seed: Array<Int8>, seedOff: Int64, nonce: Int8, output: Array<Int8>) {
    xof.update(seed, seedOff, MLKEMEngine.SymBytes)
    xof.update(nonce)
    xof.doFinal(output, 0, output.size)
    }

}