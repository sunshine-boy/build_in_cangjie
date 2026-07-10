// DigestOutputStream.cj — 自动翻译
// 源: org.bouncycastle.crypto.io.DigestOutputStream
// 模块: bouncycastle::crypto::io

use bouncycastle::crypto::Digest
use std::io

class DigestOutputStream {

    public func write(b: Int64) {
    digest.update((byte)b)
    }

    public func getDigest(): Array<Int8> {
    let res: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(res, 0)
    return res
    }

}