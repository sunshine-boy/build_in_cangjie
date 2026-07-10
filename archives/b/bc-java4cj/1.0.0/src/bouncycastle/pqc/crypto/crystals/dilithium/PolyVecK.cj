// PolyVecK.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.crystals.dilithium.PolyVecK
// 模块: bouncycastle::pqc::crypto::crystals::dilithium

class PolyVecK {

    public func getVectorIndex(i: Int64): Poly {
    return vec[i]
    }

    public func setVectorIndex(i: Int64, p: Poly) {
    this.vec[i] = p
    }

    public func uniformEta(seed: Array<Int8>, nonce: Int16) {
    var i: Int64
    let n: Int16 = nonce
    while (i < dilithiumK) {
        getVectorIndex(i).uniformEta(seed, n++)
        ++i
    }
    }

    public func reduce() {
    for (i in 0..dilithiumK) {
        this.getVectorIndex(i).reduce()
    }
    }

    public func invNttToMont() {
    for (i in 0..dilithiumK) {
        this.getVectorIndex(i).invNttToMont()
    }
    }

    public func addPolyVecK(b: PolyVecK) {
    for (i in 0..dilithiumK) {
        this.getVectorIndex(i).addPoly(b.getVectorIndex(i))
    }
    }

    public func conditionalAddQ() {
    for (i in 0..dilithiumK) {
        this.getVectorIndex(i).conditionalAddQ()
    }
    }

    public func power2Round(pvk: PolyVecK) {
    for (i in 0..dilithiumK) {
        this.getVectorIndex(i).power2Round(pvk.getVectorIndex(i))
    }
    }

    public func polyVecNtt() {
    var i: Int64
    while (i < dilithiumK) {
        this.vec[i].polyNtt()
        ++i
    }
    }

    public func decompose(v: PolyVecK) {
    for (i in 0..dilithiumK) {
        this.getVectorIndex(i).decompose(v.getVectorIndex(i))
    }
    }

    public func packW1(): Array<Int8> {
    let out: Array<Int8> = Array<Int8>(dilithiumK * engine.getDilithiumPolyW1PackedBytes())
    var i: Int64
    while (i < dilithiumK) {
        Array::copyOf(this.getVectorIndex(i).w1Pack(),  engine.getDilithiumPolyW1PackedBytes())
        ++i
    }
    return out
    }

    public func pointwisePolyMontgomery(a: Poly, v: PolyVecK) {
    for (i in 0..dilithiumK) {
        this.getVectorIndex(i).pointwiseMontgomery(a, v.getVectorIndex(i))
    }
    }

    public func subtract(inpVec: PolyVecK) {
    for (i in 0..dilithiumK) {
        this.getVectorIndex(i).subtract(inpVec.getVectorIndex(i))
    }
    }

    public func checkNorm(bound: Int64): Bool {
    for (i in 0..dilithiumK) {
        if (this.getVectorIndex(i).checkNorm(bound)) {
            return true
        }
    }
    return false
    }

    public func makeHint(v0: PolyVecK, v1: PolyVecK): Int64 {
    int i, s = 0
    while (i < dilithiumK) {
        s += this.getVectorIndex(i).polyMakeHint(v0.getVectorIndex(i), v1.getVectorIndex(i))
        ++i
    }
    return s
    }

    public func useHint(u: PolyVecK, h: PolyVecK) {
    for (i in 0..dilithiumK) {
        this.getVectorIndex(i).polyUseHint(u.getVectorIndex(i), h.getVectorIndex(i))
    }
    }

    public func shiftLeft() {
    for (i in 0..dilithiumK) {
        this.getVectorIndex(i).shiftLeft()
    }
    }

    public func toString(): String {
    let out: String = "["
    for (i in 0..dilithiumK) {
        out += i + " " + this.getVectorIndex(i).toString()
        if (i == dilithiumK - 1) {
            continue
        }
        out += ",\n"
    }
    out += "]"
    return out
    }

}