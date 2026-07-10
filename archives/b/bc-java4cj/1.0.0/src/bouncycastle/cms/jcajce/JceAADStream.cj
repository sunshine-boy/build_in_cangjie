// JceAADStream.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceAADStream
// 模块: bouncycastle::cms::jcajce

use javax::crypto::Cipher
use std::io

class JceAADStream {

    public func write(buf: Array<Int8>, off: Int64, len: Int64) {
    cipher.updateAAD(buf, off, len)
    }

}