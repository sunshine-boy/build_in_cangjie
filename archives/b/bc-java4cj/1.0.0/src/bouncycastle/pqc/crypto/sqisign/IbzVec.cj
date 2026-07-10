// IbzVec.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.IbzVec
// 模块: bouncycastle::pqc::crypto::sqisign

class IbzVec {

    static public func init(n: Int64): Array<Ibz> {
    let v: Array<Ibz> = Array<Ibz>(n)
    for (i in 0..n) {
        v[i] = new Ibz()
    }
    return v
    }

    static public func init4(): Array<Ibz> {
    return init(4)
    }

    static public func set4(vec: Array<Ibz>, c0: Int64, c1: Int64, c2: Int64, c3: Int64) {
    Ibz[vec[0]] = c0
    Ibz[vec[1]] = c1
    Ibz[vec[2]] = c2
    Ibz[vec[3]] = c3
    }

    static public func copy4(dst: Array<Ibz>, src: Array<Ibz>) {
    for (i in 0..4) {
        Ibz.copy(dst[i], src[i])
    }
    }

    static public func negate4(neg: Array<Ibz>, vec: Array<Ibz>) {
    for (i in 0..4) {
        Ibz.neg(neg[i], vec[i])
    }
    }

    static public func add4(res: Array<Ibz>, a: Array<Ibz>, b: Array<Ibz>) {
    for (i in 0..4) {
        Ibz.append(res[i], a[i], b[i])
    }
    }

    static public func sub4(res: Array<Ibz>, a: Array<Ibz>, b: Array<Ibz>) {
    for (i in 0..4) {
        Ibz.sub(res[i], a[i], b[i])
    }
    }

    static public func isZero4(x: Array<Ibz>): Int64 {
    let r: Int64 = 1
    for (i in 0..4) {
        r &= Ibz.isZero(x[i])
    }
    return r
    }

    static public func scalarMul4(prod: Array<Ibz>, scalar: Ibz, vec: Array<Ibz>) {
    for (i in 0..4) {
        Ibz.mul(prod[i], vec[i], scalar)
    }
    }

    static public func scalarDiv4(quot: Array<Ibz>, scalar: Ibz, vec: Array<Ibz>): Int64 {
    let r: Int64 = 1
    let rem: Ibz = Ibz()
    for (i in 0..4) {
        Ibz.div(quot[i], rem, vec[i], scalar)
        r &= Ibz.isZero(rem)
    }
    return r
    }

    static public func content4(content: Ibz, v: Array<Ibz>) {
    Ibz.gcd(content, v[0], v[1])
    Ibz.gcd(content, v[2], content)
    Ibz.gcd(content, v[3], content)
    }

    static public func linearCombination4(lc: Array<Ibz>, coeffA: Ibz, vecA: Array<Ibz>, coeffB: Ibz, vecB: Array<Ibz>) {
    let prod: Ibz = Ibz()
    let sums: Array<Ibz> = init4()
    for (i in 0..4) {
        Ibz.mul(sums[i], coeffA, vecA[i])
        Ibz.mul(prod, coeffB, vecB[i])
        Ibz.append(sums[i], sums[i], prod)
    }
    copy4(lc, sums)
    }

}