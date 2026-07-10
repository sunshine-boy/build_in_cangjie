// MarkerPacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.MarkerPacket
// 模块: bouncycastle::bcpg

use std::io

class MarkerPacket {

    public func encode(out: BCPGOutputStream) {
    out.writePacket(hasNewPacketFormat(), MARKER, marker)
    }

}