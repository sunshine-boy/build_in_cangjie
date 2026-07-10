// PolyVecMatrix.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.crystals.dilithium.PolyVecMatrix
// 模块: bouncycastle::pqc::crypto::crystals::dilithium

class PolyVecMatrix {

    public func pointwiseMontgomery(t: PolyVecK, v: PolyVecL) {
    var i: Int64
    while (i < dilithiumK) {
        t.getVectorIndex(i).pointwiseAccountMontgomery(mat[i], v)
        ++i
    }
    }

    public func expandMatrix(rho: Array<Int8>) {
    int i, j
    while (i < dilithiumK) {
        while (j < dilithiumL) {
            this.mat[i].getVectorIndex(j).uniformBlocks(rho, (short)((i << 8) + j))
            ++j
        }
        ++i
    }
    }

    public func addString(): String {
    let out: String = "["
    var i: Int64
    while (i < dilithiumK) {
        out += "Outer Matrix " + i + " ["
        out += this.mat[i].toString()
        if (i == dilithiumK - 1) {
            out += "]\n";
                continue
        }
        out += "],\n"
        i++
    }
    out += "]\n"
    return out
    }

    public func toString(name: String): String {
    return name + ": \n" + this.addString()
    }

}