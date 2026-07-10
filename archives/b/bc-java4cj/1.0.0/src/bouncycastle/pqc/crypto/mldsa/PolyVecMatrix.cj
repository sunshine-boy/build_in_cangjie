// PolyVecMatrix.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mldsa.PolyVecMatrix
// 模块: bouncycastle::pqc::crypto::mldsa

class PolyVecMatrix {

    public func pointwiseMontgomery(t: PolyVecK, v: PolyVecL) {
    for (i in 0..matrix.size) {
        t.getVectorIndex(i).pointwiseAccountMontgomery(matrix[i], v)
    }
    }

    public func expandMatrix(rho: Array<Int8>) {
    for (i in 0..matrix.size) {
        matrix[i].uniformBlocks(rho, i << 8)
    }
    }

    public func addString(): String {
    let out: String = "["
    for (i in 0..matrix.size) {
        out += "Outer Matrix " + i + " ["
        out += matrix[i].toString()
        if (i == matrix.size - 1) {
            out += "]\n";
                continue
        }
        out += "],\n"
    }
    out += "]\n"
    return out
    }

    public func toString(name: String): String {
    return name + ": \n" + this.addString()
    }

}