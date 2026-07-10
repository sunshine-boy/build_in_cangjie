// ExperimentalPacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.ExperimentalPacket
// 模块: bouncycastle::bcpg

use bouncycastle::util::Arrays
use std::io

class ExperimentalPacket {

    public func getTag(): Int64 {
    return getPacketTag()
    }

    public func getContents(): Array<Int8> {
    return Arrays.clone(contents)
    }

    public func encode(out: BCPGOutputStream) {
    out.writePacket(hasNewPacketFormat(), getPacketTag(), contents)
    }

}