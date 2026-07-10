// UnknownPacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.UnknownPacket
// 模块: bouncycastle::bcpg

use bouncycastle::util::Arrays
use std::io

class UnknownPacket {

    public func getContents(): Array<Int8> {
    return Arrays.clone(contents)
    }

    public func encode(out: BCPGOutputStream) {
    out.writePacket(hasNewPacketFormat(), getPacketTag(), contents)
    }

}