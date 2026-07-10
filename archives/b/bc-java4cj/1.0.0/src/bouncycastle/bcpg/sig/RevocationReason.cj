// RevocationReason.cj — 自动翻译
// 源: org.bouncycastle.bcpg.sig.RevocationReason
// 模块: bouncycastle::bcpg::sig

use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags
use bouncycastle::util::Arrays
use bouncycastle::util::Strings

class RevocationReason {

    static public func createData(reason: Int8, description: String): Array<Int8> {
    return Arrays.prepend(Strings.toUTF8ByteArray(description), reason)
    }

    static public func verifyData(data: Array<Int8>): Array<Int8> {
    if (data.size < 1)        {
            throw new IllegalArgumentException("Truncated revocation reason subpacket") {
    }
    return data
    }

    public func getRevocationReason(): Int8 {
    return data[0]
    }

    public func getRevocationDescription(): String {
    if (data.size == 1) {
        return ""
    }
    return Strings.fromUTF8ByteArray(data, 1, data.size - 1)
    }

}