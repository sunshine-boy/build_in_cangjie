// MacOutputStream.cj — 自动翻译
// 源: org.bouncycastle.jcajce.io.MacOutputStream
// 模块: bouncycastle::jcajce::io

use javax::crypto::Mac
use std::io

class MacOutputStream {

    public func write(b: Int64) {
    mac.update((byte)b)
    }

    public func getMac(): Array<Int8> {
    return mac.doFinal()
    }

}