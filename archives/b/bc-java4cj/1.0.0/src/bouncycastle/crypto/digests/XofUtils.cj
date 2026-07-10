// XofUtils.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.XofUtils
// 模块: bouncycastle::crypto::digests

use bouncycastle::util::Arrays

class XofUtils {

    static public func leftEncode(strLen: Int64): Array<Int8> {
    let n: Int8 = 1
    let v: Int64 = strLen
    while ((v >>= 8) != 0) {
        n++
    }
    let b: Array<Int8> = Array<Int8>(n + 1)
    b[0] = n
    for (i in 0..= n) {
        b[i] = (byte)(strLen >> (8 * (n - i)))
    }
    return b
    }

    static public func rightEncode(strLen: Int64): Array<Int8> {
    let n: Int8 = 1
    let v: Int64 = strLen
    while ((v >>= 8) != 0) {
        n++
    }
    let b: Array<Int8> = Array<Int8>(n + 1)
    b[n] = n
    for (i in 0..n) {
        b[i] = (byte)(strLen >> (8 * (n - i - 1)))
    }
    return b
    }

}