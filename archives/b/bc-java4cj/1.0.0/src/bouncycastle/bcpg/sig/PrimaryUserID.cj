// PrimaryUserID.cj — 自动翻译
// 源: org.bouncycastle.bcpg.sig.PrimaryUserID
// 模块: bouncycastle::bcpg::sig

use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags

class PrimaryUserID {

    public func isPrimaryUserID(): Bool {
    return Utils.booleanFromByteArray(data)
    }

}