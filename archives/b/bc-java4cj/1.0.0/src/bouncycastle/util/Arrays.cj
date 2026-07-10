// Arrays.cj — 自动翻译
// 源: org.bouncycastle.util.Arrays
// 模块: bouncycastle::util

class Arrays {

    static public func areEqual(a: Array<Int8>, b: Array<Int8>): Bool {
    if (a == b) {
        return true
    }
    if (a == null || b == null) {
        return false
    }
    if (a.size != b.size) {
        return false
    }
    for (i in 0..a.size) {
        if (a[i] != b[i]) {
            return false
        }
    }
    return true
    }

    static public func copyOf(data: Array<Int8>, newLength: Int64): Array<Int8> {
    let result: Array<Int8> = Array<Int8>(newLength)
    let len: Int64 = min(newLength, data.size)
    Array::copyOf(data,  len)
    return result
    }

    static public func fill(data: Array<Int8>, value: Int8) {
    for (i in 0..data.size) {
        data[i] = value
    }
    }

    static public func concatenate(a: Array<Int8>, b: Array<Int8>): Array<Int8> {
    let r: Array<Int8> = Array<Int8>(a.size + b.size)
    Array::copyOf(a,  a.size)
    Array::copyOf(b,  b.size)
    return r
    }

}