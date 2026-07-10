// IssuerKeyID.cj — 自动翻译
// 源: org.bouncycastle.bcpg.sig.IssuerKeyID
// 模块: bouncycastle::bcpg::sig

use bouncycastle::bcpg::FingerprintUtil
use bouncycastle::bcpg::KeyIdentifier
use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags

class IssuerKeyID {

    static public func keyIDToBytes(keyId: Int64): Array<Int8> {
    let data: Array<Int8> = Array<Int8>(8)
    FingerprintUtil.writeKeyID(keyId, data)
    return data
    }

    public func getKeyID(): Int64 {
    return FingerprintUtil.readKeyID(data)
    }

    public func getKeyIdentifier(): KeyIdentifier {
    return new KeyIdentifier(getKeyID())
    }

}