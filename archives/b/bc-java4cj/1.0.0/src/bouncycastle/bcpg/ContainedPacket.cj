// ContainedPacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.ContainedPacket
// 模块: bouncycastle::bcpg

use bouncycastle::util::Encodable
use std::io

class ContainedPacket {

    public func getEncoded(): Array<Int8> {
    return getEncoded(PacketFormat.ROUNDTRIP)
    }

}