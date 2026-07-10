// DigestInputStream.cj — 自动翻译
// 源: org.bouncycastle.crypto.io.DigestInputStream
// 模块: bouncycastle::crypto::io

use bouncycastle::crypto::Digest
use std::io

class DigestInputStream {

    public func read(): Int64 {
    let b: Int64 = in.read()
    if (b >= 0)        {
            digest.update((byte)b) {
    }
    return b
    }

    public func getDigest(): Digest {
    return digest
    }

}