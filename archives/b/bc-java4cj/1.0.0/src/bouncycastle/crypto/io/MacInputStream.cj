// MacInputStream.cj — 自动翻译
// 源: org.bouncycastle.crypto.io.MacInputStream
// 模块: bouncycastle::crypto::io

use bouncycastle::crypto::Mac
use std::io

class MacInputStream {

    public func read(): Int64 {
    let b: Int64 = in.read()
    if (b >= 0)        {
            mac.update((byte)b) {
    }
    return b
    }

    public func getMac(): Mac {
    return mac
    }

}