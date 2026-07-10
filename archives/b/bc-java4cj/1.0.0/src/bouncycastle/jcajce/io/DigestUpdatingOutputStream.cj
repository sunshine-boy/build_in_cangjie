// DigestUpdatingOutputStream.cj — 自动翻译
// 源: org.bouncycastle.jcajce.io.DigestUpdatingOutputStream
// 模块: bouncycastle::jcajce::io

use std::io
use std::security

class DigestUpdatingOutputStream {

    public func write(bytes: Array<Int8>, off: Int64, len: Int64) {
    digest.update(bytes, off, len)
    }

}