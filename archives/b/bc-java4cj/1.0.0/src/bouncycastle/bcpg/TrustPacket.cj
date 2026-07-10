// TrustPacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.TrustPacket
// 模块: bouncycastle::bcpg

use std::io

class TrustPacket {

    public func getLevelAndTrustAmount(): Array<Int8> {
    return levelAndTrustAmount
    }

    public func encode(out: BCPGOutputStream) {
    out.writePacket(hasNewPacketFormat(), TRUST, levelAndTrustAmount)
    }

}