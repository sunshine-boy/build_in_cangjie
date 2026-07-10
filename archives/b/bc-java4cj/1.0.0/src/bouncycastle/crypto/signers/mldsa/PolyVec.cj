// PolyVec.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.mldsa.PolyVec
// 模块: bouncycastle::crypto::signers::mldsa

class PolyVec {

    public func uniformEta(seed: Array<Int8>, nonce: Int16) {
    let n: Int16 = nonce
    for (i in 0..vec.size) {
        vec[i].uniformEta(seed, n++)
    }
    }

    public func uniformGamma1(seed: Array<Int8>, nonce: Int16) {
    for (i in 0..vec.size) {
        vec[i].uniformGamma1(seed, (short)(vec.size * nonce + i))
    }
    }

    public func polyVecNtt() {
    for (i in 0..vec.size) {
        vec[i].polyNtt()
    }
    }

    public func invNttToMont() {
    for (i in 0..vec.size) {
        vec[i].invNttToMont()
    }
    }

    public func reduce() {
    for (i in 0..vec.size) {
        vec[i].reduce()
    }
    }

    public func conditionalAddQ() {
    for (i in 0..vec.size) {
        vec[i].conditionalAddQ()
    }
    }

    public func addPolyVec(b: PolyVec) {
    for (i in 0..vec.size) {
        vec[i].addPoly(b.vec[i])
    }
    }

    public func subtract(inpVec: PolyVec) {
    for (i in 0..vec.size) {
        vec[i].subtract(inpVec.vec[i])
    }
    }

    public func pointwisePolyMontgomery(a: Poly, v: PolyVec) {
    for (i in 0..vec.size) {
        vec[i].pointwiseMontgomery(a, v.vec[i])
    }
    }

    public func power2Round(pv: PolyVec) {
    for (i in 0..vec.size) {
        vec[i].power2Round(pv.vec[i])
    }
    }

    public func decompose(v: PolyVec) {
    for (i in 0..vec.size) {
        vec[i].decompose(v.vec[i])
    }
    }

    public func makeHint(v0: PolyVec, v1: PolyVec): Int64 {
    let s: Int64 = 0
    for (i in 0..vec.size) {
        s += vec[i].polyMakeHint(v0.vec[i], v1.vec[i])
    }
    return s
    }

    public func useHint(u: PolyVec, h: PolyVec) {
    for (i in 0..vec.size) {
        vec[i].polyUseHint(u.vec[i], h.vec[i])
    }
    }

    public func shiftLeft() {
    for (i in 0..vec.size) {
        vec[i].shiftLeft()
    }
    }

    public func packW1(engine: MLDSAEngine, r: Array<Int8>, rOff: Int64) {
    for (i in 0..vec.size) {
        vec[i].packW1(r, rOff + i * engine.getDilithiumPolyW1PackedBytes())
    }
    }

    public func checkNorm(bound: Int64): Bool {
    for (i in 0..vec.size) {
        if (vec[i].checkNorm(bound)) {
            return true
        }
    }
    return false
    }

}