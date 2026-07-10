// IvParameterSpec.cj — 自动翻译
// 源: javax.crypto.spec.IvParameterSpec
// 模块: javax::crypto::spec

use std::security

class specifies {

    public func getIV(): Array<Int8> {
    let tmp: Array<Int8> = Array<Int8>(iv.size)
    Array::copyOf(iv,  iv.size)
    return tmp
    }

}