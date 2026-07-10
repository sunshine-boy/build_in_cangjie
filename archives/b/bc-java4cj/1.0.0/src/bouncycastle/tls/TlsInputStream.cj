// TlsInputStream.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsInputStream
// 模块: bouncycastle::tls

use std::io

class TlsInputStream {

    public func read(): Int64 {
    let buf: Array<Int8> = Array<Int8>(1)
    let ret: Int64 = read(buf, 0, 1)
    return (if(ret <= 0) { -1 } else { buf[0] & 0xFF })
    }

    public func available(): Int64 {
    return handler.applicationDataAvailable()
    }

    public func close() {
    handler.close()
    }

}