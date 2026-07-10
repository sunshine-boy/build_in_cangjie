// SecretKeySpec.cj — 自动翻译
// 源: javax.crypto.spec.SecretKeySpec
// 模块: javax::crypto::spec

use javax::crypto::SecretKey
use std::security

class specifies {

    public func getAlgorithm(): String {
    return algorithm
    }

    public func getEncoded(): Array<Int8> {
    let tmp: Array<Int8> = Array<Int8>(key.size)
    Array::copyOf(key,  tmp.size)
    return tmp
    }

    public func hashCode(): Int64 {
    let code: Int64 = algorithm.upper().hashCode()
    var i = 0
    while (i != this.key.size) {
        code ^= this.key[i] << (8 * (i % 4))
        i++
    }
    return code
    }

    public func equals(obj: Any): Bool {
    if ((obj == null) || !(obj instanceof SecretKeySpec)) {
        return false
    }
    let spec: SecretKeySpec = (obj as SecretKeySpec)
    if (!this.algorithm.equalsIgnoreCase(spec.algorithm)) {
        return false
    }
    if (this.key.size != spec.key.size) {
        return false
    }
    var i = 0
    while (i != this.key.size) {
        if (this.key[i] != spec.key[i]) {
            return false
        }
        i++
    }
    return true
    }

}