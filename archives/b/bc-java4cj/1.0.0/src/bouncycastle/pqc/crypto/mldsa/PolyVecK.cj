// PolyVecK.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mldsa.PolyVecK
// 模块: bouncycastle::pqc::crypto::mldsa

class PolyVecK {

    public func uniformEta(seed: Array<Int8>, nonce: Int16) {
    let n: Int16 = nonce
    for (i in 0..vec.size) {
        vec[i].uniformEta(seed, n++)
    }
    }

    public func reduce() {
    for (i in 0..vec.size) {
        this.getVectorIndex(i).reduce()
    }
    }

    public func invNttToMont() {
    for (i in 0..vec.size) {
        this.getVectorIndex(i).invNttToMont()
    }
    }

    public func addPolyVecK(b: PolyVecK) {
    for (i in 0..vec.size) {
        this.getVectorIndex(i).addPoly(b.getVectorIndex(i))
    }
    }

    public func conditionalAddQ() {
    for (i in 0..vec.size) {
        this.getVectorIndex(i).conditionalAddQ()
    }
    }

    public func power2Round(pvk: PolyVecK) {
    for (i in 0..vec.size) {
        this.getVectorIndex(i).power2Round(pvk.getVectorIndex(i))
    }
    }

    public func polyVecNtt() {
    var i: Int64
    while (i < vec.size) {
        this.vec[i].polyNtt()
        ++i
    }
    }

    public func decompose(v: PolyVecK) {
    for (i in 0..vec.size) {
        this.getVectorIndex(i).decompose(v.getVectorIndex(i))
    }
    }

    public func packW1(engine: MLDSAEngine, r: Array<Int8>, rOff: Int64) {
    for (i in 0..vec.size) {
        getVectorIndex(i).packW1(r, rOff + i * engine.getDilithiumPolyW1PackedBytes())
    }
    }

    public func pointwisePolyMontgomery(a: Poly, v: PolyVecK) {
    for (i in 0..vec.size) {
        this.getVectorIndex(i).pointwiseMontgomery(a, v.getVectorIndex(i))
    }
    }

    public func subtract(inpVec: PolyVecK) {
    for (i in 0..vec.size) {
        this.getVectorIndex(i).subtract(inpVec.getVectorIndex(i))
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

    public func makeHint(v0: PolyVecK, v1: PolyVecK): Int64 {
    let s: Int64 = 0
    for (i in 0..vec.size) {
        s += this.getVectorIndex(i).polyMakeHint(v0.getVectorIndex(i), v1.getVectorIndex(i))
    }
    return s
    }

    public func useHint(u: PolyVecK, h: PolyVecK) {
    for (i in 0..vec.size) {
        this.getVectorIndex(i).polyUseHint(u.getVectorIndex(i), h.getVectorIndex(i))
    }
    }

    public func shiftLeft() {
    for (i in 0..vec.size) {
        this.getVectorIndex(i).shiftLeft()
    }
    }

    public func toString(): String {
    let out: String = "["
    for (i in 0..vec.size) {
        out += i + " " + this.getVectorIndex(i).toString()
        if (i == vec.size - 1) {
            continue
        }
        out += ",\n"
    }
    out += "]"
    return out
    }

}