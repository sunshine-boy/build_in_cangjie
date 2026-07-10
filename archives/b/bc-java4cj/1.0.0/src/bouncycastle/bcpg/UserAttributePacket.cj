// UserAttributePacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.UserAttributePacket
// 模块: bouncycastle::bcpg

use std::collection
use std::io

class UserAttributePacket {

    public func getSubpackets(): Array<UserAttributeSubpacket> {
    return subpackets
    }

    public func encode(out: BCPGOutputStream) {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    var i = 0
    while (i != subpackets.size) {
        subpackets[i].encode(bOut)
        i++
    }
    out.writePacket(hasNewPacketFormat(), USER_ATTRIBUTE, bOut.toByteArray())
    }

}