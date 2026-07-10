// Revocable.cj — 自动翻译
// 源: org.bouncycastle.bcpg.sig.Revocable
// 模块: bouncycastle::bcpg::sig

use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags

class Revocable {

    public func isRevocable(): Bool {
    return Utils.booleanFromByteArray(data)
    }

}