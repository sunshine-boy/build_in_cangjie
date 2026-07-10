// GF16Utils.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.snova.GF16Utils
// 模块: bouncycastle::pqc::crypto::snova

use bouncycastle::math::raw::GF16

class GF16Utils {

    static public func gf16Reduce(idx: Int64): Int64 {
    let res: Int64 = idx & 0x49249249
    let upper: Int64 = idx >>> 12
    res ^= upper ^ (upper << 3)
    upper = res >>> 12
    res ^= upper ^ (upper << 3)
    upper = res >>> 12
    res ^= upper ^ (upper << 3)
    return res & GF16_MASK
    }

}