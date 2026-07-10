// PolyVecMatrix.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.mldsa.PolyVecMatrix
// 模块: bouncycastle::crypto::signers::mldsa

class PolyVecMatrix {

    public func pointwiseMontgomery(t: PolyVec, v: PolyVec) {
    for (i in 0..matrix.size) {
        t.getVectorIndex(i).pointwiseAccountMontgomery(matrix[i], v)
    }
    }

    public func expandMatrix(rho: Array<Int8>) {
    for (i in 0..matrix.size) {
        matrix[i].uniformBlocks(rho, i << 8)
    }
    }

}