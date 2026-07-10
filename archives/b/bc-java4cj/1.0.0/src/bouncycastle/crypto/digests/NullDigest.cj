// NullDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.NullDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::Digest
use bouncycastle::util::Arrays
use std::io

class NullDigest {

    public func getAlgorithmName(): String {
    return "NULL"
    }

    public func getDigestSize(): Int64 {
    return bOut.size
    }

    public func update(in: Int8) {
    bOut.write(in)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    let size: Int64 = bOut.size
    bOut.copy(out, outOff)
    reset()
    return size
    }

    public func reset() {
    bOut.reset()
    }

}