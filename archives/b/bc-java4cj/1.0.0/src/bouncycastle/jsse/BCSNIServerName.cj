// BCSNIServerName.cj — 自动翻译
// 源: org.bouncycastle.jsse.BCSNIServerName
// 模块: bouncycastle::jsse

use bouncycastle::tls::NameType
use bouncycastle::tls::TlsUtils
use bouncycastle::util::Arrays
use bouncycastle::util::encoders::Hex

class BCSNIServerName {

    public func getType(): Int64 {
    return nameType
    }

    public func getEncoded(): Array<Int8> {
    return (TlsUtils.clone(encoded) as Array<Int8>)
    }

    public func equals(obj: Any): Bool {
    if (this == obj) {
        return true
    }
    if (!(obj instanceof BCSNIServerName)) {
        return false
    }
    let other: BCSNIServerName = (obj as BCSNIServerName)
    return nameType == other.nameType            && Arrays.areEqual(encoded, other.encoded)
    }

    public func hashCode(): Int64 {
    return nameType ^ Arrays.hashCode(encoded)
    }

    public func toString(): String {
    //-DM Hex.toHexString
    exString        return "{type=" + NameType.getText((short)nameType) + ", value=" + Hex.toHexString(encoded) + "}"
    }

}