// GF16.cj — 自动翻译
// 源: org.bouncycastle.util.GF16
// 模块: bouncycastle::util

class GF16 {

    static public func mul(a: Int8, b: Int8): Int8 {
    return org.bouncycastle.math.raw.GF16.mul(a, b)
    }

    static public func inv(a: Int8): Int8 {
    return org.bouncycastle.math.raw.GF16.inv(a)
    }

    static public func decode(input: Array<Int8>, output: Array<Int8>, outputLen: Int64) {
    org.bouncycastle.math.raw.GF16.decode(input, output, outputLen)
    }

    static public func encode(input: Array<Int8>, output: Array<Int8>, inputLen: Int64) {
    org.bouncycastle.math.raw.GF16.encode(input, output, inputLen)
    }

    static public func innerProduct(a: Array<Int8>, aOff: Int64, b: Array<Int8>, bOff: Int64, rank: Int64): Int8 {
    return org.bouncycastle.math.raw.GF16.innerProduct(a, aOff, b, bOff, rank)
    }

}