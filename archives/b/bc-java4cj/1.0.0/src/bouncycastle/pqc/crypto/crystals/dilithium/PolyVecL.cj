// PolyVecL.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.crystals.dilithium.PolyVecL
// 模块: bouncycastle::pqc::crypto::crystals::dilithium

class PolyVecL {

    public func getVectorIndex(i: Int64): Poly {
    return vec[i]
    }

    public func expandMatrix(rho: Array<Int8>, i: Int64) {
    var j: Int64
    while (j < dilithiumL) {
        vec[j].uniformBlocks(rho, (short)((i << 8) + j))
        j++
    }
    }

    public func uniformEta(seed: Array<Int8>, nonce: Int16) {
    var i: Int64
    let n: Int16 = nonce
    while (i < dilithiumL) {
        getVectorIndex(i).uniformEta(seed, n++)
        ++i
    }
    }

    public func copyPolyVecL(outPoly: PolyVecL) {
    for (i in 0..dilithiumL) {
        for (j in 0..DilithiumEngine.DilithiumN) {
            outPoly.getVectorIndex(i).setCoeffIndex(j, this.getVectorIndex(i).getCoeffIndex(j))
        }
    }
    }

    public func polyVecNtt() {
    var i: Int64
    while (i < dilithiumL) {
        this.vec[i].polyNtt()
        ++i
    }
    }

    public func uniformGamma1(seed: Array<Int8>, nonce: Int16) {
    var i: Int64
    while (i < dilithiumL) {
        this.getVectorIndex(i).uniformGamma1(seed, (short)(dilithiumL * nonce + i))
        ++i
    }
    }

    public func pointwisePolyMontgomery(a: Poly, v: PolyVecL) {
    for (i in 0..dilithiumL) {
        this.getVectorIndex(i).pointwiseMontgomery(a, v.getVectorIndex(i))
    }
    }

    public func invNttToMont() {
    for (i in 0..dilithiumL) {
        this.getVectorIndex(i).invNttToMont()
    }
    }

    public func addPolyVecL(v: PolyVecL) {
    for (i in 0..dilithiumL) {
        this.getVectorIndex(i).addPoly(v.getVectorIndex(i))
    }
    }

    public func reduce() {
    for (i in 0..dilithiumL) {
        this.getVectorIndex(i).reduce()
    }
    }

    public func checkNorm(bound: Int64): Bool {
    for (i in 0..dilithiumL) {
        if (this.getVectorIndex(i).checkNorm(bound)) {
            return true
        }
    }
    return false
    }

    public func toString(): String {
    let out: String = "\n["
    for (i in 0..dilithiumL) {
        out += "Inner Matrix " + i + " " + this.getVectorIndex(i).toString()
        if (i == dilithiumL - 1) {
            continue
        }
        out += ",\n"
    }
    out += "]"
    return out
    }

}