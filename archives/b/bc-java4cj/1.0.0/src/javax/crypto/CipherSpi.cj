// CipherSpi.cj — 自动翻译
// 源: javax.crypto.CipherSpi
// 模块: javax::crypto

use std::security

class defines {

    public func engineWrap(key: Key): Array<Int8> {
    throw Error("Underlying cipher does not support key wrapping")
    }

    public func engineGetKeySize(key: Key): Int64 {
    throw Error("Key size unavailable")
    }

}