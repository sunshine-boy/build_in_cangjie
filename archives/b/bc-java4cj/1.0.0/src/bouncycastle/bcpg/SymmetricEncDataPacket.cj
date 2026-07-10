// SymmetricEncDataPacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.SymmetricEncDataPacket
// 模块: bouncycastle::bcpg

use std::io

class SymmetricEncDataPacket {

    public func getType(): Int64 {
    return SYMMETRIC_KEY_ENC
    }

    public func encode(bcpgOut: BCPGOutputStream) {
    // nothing to add
    }

}