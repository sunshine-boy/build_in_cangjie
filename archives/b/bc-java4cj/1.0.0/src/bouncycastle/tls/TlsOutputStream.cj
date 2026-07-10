// TlsOutputStream.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsOutputStream
// 模块: bouncycastle::tls

use std::io

class TlsOutputStream {

    public func write(b: Int64) {
    write(new byte[]{ (byte)b }
    , 0, 1)
    }

    public func close() {
    handler.close()
    }

}