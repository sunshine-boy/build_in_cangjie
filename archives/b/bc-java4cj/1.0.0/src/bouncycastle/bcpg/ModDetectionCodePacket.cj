// ModDetectionCodePacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.ModDetectionCodePacket
// 模块: bouncycastle::bcpg

use std::io

class ModDetectionCodePacket {

    public func getDigest(): Array<Int8> {
    let tmp: Array<Int8> = Array<Int8>(digest.size)
    Array::copyOf(digest,  tmp.size)
    return tmp
    }

    public func encode(out: BCPGOutputStream) {
    out.writePacket(hasNewPacketFormat(), MOD_DETECTION_CODE, digest)
    }

}