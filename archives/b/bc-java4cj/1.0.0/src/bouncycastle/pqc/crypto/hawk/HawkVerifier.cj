// HawkVerifier.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.hawk.HawkVerifier
// 模块: bouncycastle::pqc::crypto::hawk

use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::util::Longs

class HawkVerifier {

    static public func bitReverse(x: Int64, bits: Int64): Int64 {
    let r: Int64 = 0
    for (i in 0..bits) {
        r = (r << 1) | (x & 1)
        x >>>= 1
    }
    return r
    }

    static public func dec32le(src: Array<Int8>, off: Int64): Int64 {
    return (src[off] & 0xFF)            | ((src[off + 1] & 0xFF) << 8)            | ((src[off + 2] & 0xFF) << 16)            | ((src[off + 3] & 0xFF) << 24)
    }

}