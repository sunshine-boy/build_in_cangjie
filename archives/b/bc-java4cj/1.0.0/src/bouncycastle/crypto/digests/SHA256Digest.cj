// SHA256Digest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.SHA256Digest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::Digest
use bouncycastle::util::Arrays

class SHA256Digest {

    public func getAlgorithmName(): String {
    return "SHA-256"
    }

    public func getDigestSize(): Int64 {
    return 32
    }

    public func update(in: Int8) {
    buffer[count++] = in
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    let result: Array<Int8> = Array<Int8>(32)
    for (i in 0..32) {
        out[outOff + i] = result[i]
    }
    reset()
    return 32
    }

    public func reset() {
    count = 0
    buffer.fill((byte)0)
    }

}