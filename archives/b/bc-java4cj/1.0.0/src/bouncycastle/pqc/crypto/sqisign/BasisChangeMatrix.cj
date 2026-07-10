// BasisChangeMatrix.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.BasisChangeMatrix
// 模块: bouncycastle::pqc::crypto::sqisign

class BasisChangeMatrix {

    static public func copy(dst: BasisChangeMatrix, src: BasisChangeMatrix) {
    for (i in 0..4) {
        for (j in 0..4) {
            Fp2.copy(dst.m[i][j], src.m[i][j])
        }
    }
    }

}