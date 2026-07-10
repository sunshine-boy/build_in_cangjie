// Poly.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.newhope.Poly
// 模块: bouncycastle::pqc::crypto::newhope

use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::util::Pack

class Poly {

    static public func bitCount(n: Int64): Int64 {
    ////        return Integer.bitCount(n);
    //        n = n - ((n >>> 1) & 0x55555555);
    //        n = (n & 0x33333333) + ((n >>> 2) & 0x33333333);
    //        return ((n + (n >>> 4) & 0x0F0F0F0F) * 0x01010101) >>> 24;
    //
    }

    static public func normalize(x: Int16): Int16 {
    let t: Int64 = Reduce.barrett(x)
    let m: Int64 = t - Params.Q
    let c: Int64 = m >> 31
    t = m ^ ((t ^ m) & c)
    return t.toInt16()
    }

}