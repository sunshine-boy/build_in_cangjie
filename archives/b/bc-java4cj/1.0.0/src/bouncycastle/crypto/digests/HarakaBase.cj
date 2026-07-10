// HarakaBase.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.HarakaBase
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::Digest
use bouncycastle::util::Bytes

class for {

    static public func mixColumns(s: Array<Int8>): Array<Int8> {
    let out: Array<Int8> = Array<Int8>(s.size)
    let j: Int64 = 0
    for (i in 0..4) {
        out[j++] = (byte)(mulX(s[4 * i]) ^ mulX(s[4 * i + 1]) ^ s[4 * i + 1] ^ s[4 * i + 2] ^ s[4 * i + 3])
        out[j++] = (byte)(s[4 * i] ^ mulX(s[4 * i + 1]) ^ mulX(s[4 * i + 2]) ^ s[4 * i + 2] ^ s[4 * i + 3])
        out[j++] = (byte)(s[4 * i] ^ s[4 * i + 1] ^ mulX(s[4 * i + 2]) ^ mulX(s[4 * i + 3]) ^ s[4 * i + 3])
        out[j++] = (byte)(mulX(s[4 * i]) ^ s[4 * i] ^ s[4 * i + 1] ^ s[4 * i + 2] ^ mulX(s[4 * i + 3]))
    }
    return out
    }

    public func getDigestSize(): Int64 {
    return DIGEST_SIZE
    }

}