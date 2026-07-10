// HandshakeTimeoutInputStream.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.HandshakeTimeoutInputStream
// 模块: bouncycastle::jsse::provider

use bouncycastle::tls::TlsTimeoutException
use std::io
use std::net

class HandshakeTimeoutInputStream {

    public func read(): Int64 {
    let b: Array<Int8> = Array<Int8>(1)
    let n: Int64 = read(b, 0, 1)
    return (if(n < 0) { -1 } else { (b[0] & 0xFF) })
    }

}