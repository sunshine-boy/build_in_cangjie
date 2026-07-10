// HandshakeMessageInput.cj — 自动翻译
// 源: org.bouncycastle.tls.HandshakeMessageInput
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsHash
use std::io

class HandshakeMessageInput {

    public func markSupported(): Bool {
    return false
    }

    public func mark(readAheadLimit: Int64) {
    throw Error()
    }

    public func updateHash(hash: TlsHash) {
    hash.update(buf, mark, count - mark)
    }

}