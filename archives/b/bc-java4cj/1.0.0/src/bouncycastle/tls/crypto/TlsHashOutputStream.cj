// TlsHashOutputStream.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.TlsHashOutputStream
// 模块: bouncycastle::tls::crypto

use std::io

class TlsHashOutputStream {

    public func write(b: Int64) {
    hash.update(new byte[]{ (byte)b }
    , 0, 1)
    }

}