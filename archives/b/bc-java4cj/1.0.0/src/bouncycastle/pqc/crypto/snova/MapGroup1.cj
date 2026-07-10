// MapGroup1.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.snova.MapGroup1
// 模块: bouncycastle::pqc::crypto::snova

use bouncycastle::math::raw::GF16

class MapGroup1 {

    static public func decodeAlpha(input: Array<Int8>, inOff: Int64, alpha: Array<Array<Array<Int8>>>, len: Int64): Int64 {
    let rlt: Int64 = 0
    for (i in 0..alpha.size) {
        rlt += decodeArray(input, inOff + rlt, alpha[i], len - rlt)
    }
    return rlt
    }

}