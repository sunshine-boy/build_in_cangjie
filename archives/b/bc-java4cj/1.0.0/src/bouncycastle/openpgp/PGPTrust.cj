// PGPTrust.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPTrust
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::BCPGInputStream
use bouncycastle::bcpg::TrustPacket
use bouncycastle::util::Arrays
use std::io

class PGPTrust {

    public func getPacket(): TrustPacket {
    return packet
    }

    public func getLevelAndTrust(): Array<Int8> {
    return Arrays.clone(packet.getLevelAndTrustAmount())
    }

}