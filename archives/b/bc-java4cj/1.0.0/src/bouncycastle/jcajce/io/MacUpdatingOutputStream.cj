// MacUpdatingOutputStream.cj — 自动翻译
// 源: org.bouncycastle.jcajce.io.MacUpdatingOutputStream
// 模块: bouncycastle::jcajce::io

use javax::crypto::Mac
use std::io

class MacUpdatingOutputStream {

    public func write(bytes: Array<Int8>, off: Int64, len: Int64) {
    mac.update(bytes, off, len)
    }

}