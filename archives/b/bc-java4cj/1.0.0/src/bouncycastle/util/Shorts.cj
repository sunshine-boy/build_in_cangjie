// Shorts.cj — 自动翻译
// 源: org.bouncycastle.util.Shorts
// 模块: bouncycastle::util

class Shorts {

    static public func valueOf(value: Int16): Int16 {
    return Int16(value)
    }

    static public func xorTo(len: Int64, x: Array<Int16>, z: Array<Int16>) {
    for (i in 0..len) {
        z[i] ^= x[i]
    }
    }

}