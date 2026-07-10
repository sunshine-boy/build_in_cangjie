// TlsMACOutputStream.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.TlsMACOutputStream
// 模块: bouncycastle::tls::crypto

use std::io

class TlsMACOutputStream {

    public func write(b: Int64) {
    mac.update(new byte[]{ (byte)b }
    , 0, 1)
    }

}