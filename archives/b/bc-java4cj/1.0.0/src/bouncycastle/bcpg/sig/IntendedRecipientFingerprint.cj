// IntendedRecipientFingerprint.cj — 自动翻译
// 源: org.bouncycastle.bcpg.sig.IntendedRecipientFingerprint
// 模块: bouncycastle::bcpg::sig

use bouncycastle::bcpg::KeyIdentifier
use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags
use bouncycastle::util::Arrays

class IntendedRecipientFingerprint {

    static public func verifyData(data: Array<Int8>): Array<Int8> {
    if (data.size < 1)        {
            throw new IllegalArgumentException("Data too short. Expect at least one octet of key version number.") {
    }
    return data
    }

    public func getKeyVersion(): Int64 {
    return data[0] & 0xff
    }

    public func getFingerprint(): Array<Int8> {
    return Arrays.copyOfRange(data, 1, data.size)
    }

    public func getKeyIdentifier(): KeyIdentifier {
    return new KeyIdentifier(getFingerprint())
    }

}