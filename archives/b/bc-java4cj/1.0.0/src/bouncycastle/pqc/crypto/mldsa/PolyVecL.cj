// PolyVecL.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mldsa.PolyVecL
// 模块: bouncycastle::pqc::crypto::mldsa

class PolyVecL {

    public func getVectorIndex(i: Int64): Poly {
    return vec[i]
    }

    public func uniformEta(seed: Array<Int8>, nonce: Int16) {
    var i: Int64
    let n: Int16 = nonce
    while (i < vec.size) {
        getVectorIndex(i).uniformEta(seed, n++)
        ++i
    }
    }

    public func polyVecNtt() {
    for (i in 0..vec.size) {
        this.vec[i].polyNtt()
    }
    }

    public func uniformGamma1(seed: Array<Int8>, nonce: Int16) {
    for (i in 0..vec.size) {
        this.getVectorIndex(i).uniformGamma1(seed, (short)(vec.size * nonce + i))
    }
    }

    public func pointwisePolyMontgomery(a: Poly, v: PolyVecL) {
    for (i in 0..vec.size) {
        this.getVectorIndex(i).pointwiseMontgomery(a, v.getVectorIndex(i))
    }
    }

    public func invNttToMont() {
    for (i in 0..vec.size) {
        this.getVectorIndex(i).invNttToMont()
    }
    }

    public func addPolyVecL(v: PolyVecL) {
    for (i in 0..vec.size) {
        this.getVectorIndex(i).addPoly(v.getVectorIndex(i))
    }
    }

    public func reduce() {
    for (i in 0..vec.size) {
        this.getVectorIndex(i).reduce()
    }
    }

    public func checkNorm(bound: Int64): Bool {
    for (i in 0..vec.size) {
        if (this.getVectorIndex(i).checkNorm(bound)) {
            return true
        }
    }
    return false
    }

    public func toString(): String {
    let out: String = "\n["
    for (i in 0..vec.size) {
        out += "Inner Matrix " + i + " " + this.getVectorIndex(i).toString()
        if (i == vec.size - 1) {
            continue
        }
        out += ",\n"
    }
    out += "]"
    return out
    }

}