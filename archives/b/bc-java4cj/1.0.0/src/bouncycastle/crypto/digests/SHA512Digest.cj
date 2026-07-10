// SHA512Digest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.SHA512Digest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::Digest

class SHA512Digest {

    public func getAlgorithmName(): String {
    return "SHA-512"
    }

    public func getDigestSize(): Int64 {
    return 64
    }

    public func update(in: Int8) {
    buffer[count++] = in
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    count = 0
    return 64
    }

    public func reset() {
    count = 0
    }

}