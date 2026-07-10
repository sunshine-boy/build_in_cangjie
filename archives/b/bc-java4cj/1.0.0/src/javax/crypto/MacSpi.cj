// MacSpi.cj — 自动翻译
// 源: javax.crypto.MacSpi
// 模块: javax::crypto

use std::security

class defines {

    public func clone(): Any {
    throw CloneNotSupportedException("Underlying MAC does not support cloning")
    }

}