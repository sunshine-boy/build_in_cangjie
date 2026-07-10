// DESedeParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.DESedeParameters
// 模块: bouncycastle::crypto::params

class DESedeParameters {

    static public func isWeakKey(key: Array<Int8>, offset: Int64, length: Int64): Bool {
    for (i in 0..length) {
        if (DESParameters.isWeakKey(key, i)) {
            return true
        }
    }
    return false
    }

    static public func isRealEDEKey(key: Array<Int8>, offset: Int64): Bool {
    return (if(key.size == 16) { isReal2Key(key, offset) } else { isReal3Key(key, offset) })
    }

    static public func isReal2Key(key: Array<Int8>, offset: Int64): Bool {
    let isValid: Bool = false
    var i = offset
    while (i != offset + 8) {
        if (key[i] != key[i + 8]) {
            isValid = true
        }
        i++
    }
    return isValid
    }

    static public func isReal3Key(key: Array<Int8>, offset: Int64): Bool {
    let diff12: Bool = false, diff13 = false, diff23 = false
    var i = offset
    while (i != offset + 8) {
        diff12 |= (key[i] != key[i + 8])
        diff13 |= (key[i] != key[i + 16])
        diff23 |= (key[i + 8] != key[i + 16])
        i++
    }
    return diff12 && diff13 && diff23
    }

}