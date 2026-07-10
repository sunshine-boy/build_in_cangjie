// Bits.cj — 自动翻译
// 源: org.bouncycastle.math.raw.Bits
// 模块: bouncycastle::math::raw

class Bits {

    static public func bitPermuteStep(x: Int64, m: Int64, s: Int64): Int64 {
    let t: Int64 = (x ^ (x >>> s)) & m
    return (t ^ (t <<  s)) ^ x
    }

    static public func bitPermuteStepSimple(x: Int64, m: Int64, s: Int64): Int64 {
    return ((x & m) << s) | ((x >>> s) & m)
    }

}