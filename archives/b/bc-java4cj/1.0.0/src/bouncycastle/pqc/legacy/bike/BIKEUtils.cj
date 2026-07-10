// BIKEUtils.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.bike.BIKEUtils
// 模块: bouncycastle::pqc::legacy::bike

use bouncycastle::crypto::Xof
use bouncycastle::util::Pack

class BIKEUtils {

    static public func CHECK_BIT(tmp: Array<Int8>, position: Int64): Int64 {
    let index: Int64 = position / 8
    let pos: Int64 = position % 8
    return ((tmp[index] >>> (pos))  & 0x01)
    }

    static public func SET_BIT(tmp: Array<Int8>, position: Int64) {
    let index: Int64 = position/8
    let pos: Int64 = position%8
    tmp[index] |= (long)(1L << (long)(pos))
    }

}