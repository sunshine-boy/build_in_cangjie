// PGPKeyRing.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPKeyRing
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::BCPGInputStream
use bouncycastle::bcpg::Packet
use bouncycastle::bcpg::PacketTags
use bouncycastle::bcpg::SignaturePacket
use bouncycastle::bcpg::TrustPacket
use bouncycastle::bcpg::UnsupportedPacketVersionException
use bouncycastle::bcpg::UserAttributePacket
use bouncycastle::bcpg::UserDataPacket
use bouncycastle::bcpg::UserIDPacket
use std::collection
use std::io

class for {

    static public func isUserTag(tag: Int64): Bool {
    match (tag) {
        case PacketTags.USER_ATTRIBUTE =>
        case PacketTags.USER_ID =>
        return true
    }
    }

}