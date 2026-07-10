// RegularExpression.cj — 自动翻译
// 源: org.bouncycastle.bcpg.sig.RegularExpression
// 模块: bouncycastle::bcpg::sig

use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags
use bouncycastle::util::Arrays
use bouncycastle::util::Strings

class RegularExpression {

    public func getRegex(): String {
    // last byte is null terminator
    rminator        return Strings.fromUTF8ByteArray(data, 0, data.size - 1)
    }

    public func getRawRegex(): Array<Int8> {
    return Arrays.clone(data)
    }

    static public func toNullTerminatedUTF8ByteArray(string: String): Array<Int8> {
    let utf8: Array<Int8> = Strings.toUTF8ByteArray(string)
    return Arrays.append(utf8, (byte)0)
    }

}