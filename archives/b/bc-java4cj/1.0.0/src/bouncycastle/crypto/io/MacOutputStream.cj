// MacOutputStream.cj — 自动翻译
// 源: org.bouncycastle.crypto.io.MacOutputStream
// 模块: bouncycastle::crypto::io

use bouncycastle::crypto::Mac
use std::io

class MacOutputStream {

    public func write(b: Int64) {
    mac.update((byte)b)
    }

    public func getMac(): Array<Int8> {
    let res: Array<Int8> = Array<Int8>(mac.getMacSize())
    mac.doFinal(res, 0)
    return res
    }

}