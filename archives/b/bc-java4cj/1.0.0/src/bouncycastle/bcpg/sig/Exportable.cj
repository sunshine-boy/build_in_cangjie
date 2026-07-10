// Exportable.cj — 自动翻译
// 源: org.bouncycastle.bcpg.sig.Exportable
// 模块: bouncycastle::bcpg::sig

use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags

class Exportable {

    public func isExportable(): Bool {
    return Utils.booleanFromByteArray(data)
    }

}