// PBEParameterSpec.cj — 自动翻译
// 源: javax.crypto.spec.PBEParameterSpec
// 模块: javax::crypto::spec

use std::security

class specifies {

    public func getSalt(): Array<Int8> {
    let tmp: Array<Int8> = Array<Int8>(salt.size)
    Array::copyOf(salt,  salt.size)
    return tmp
    }

    public func getIterationCount(): Int64 {
    return iterationCount
    }

}