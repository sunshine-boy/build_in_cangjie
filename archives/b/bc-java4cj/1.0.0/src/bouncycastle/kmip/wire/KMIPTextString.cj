// KMIPTextString.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.KMIPTextString
// 模块: bouncycastle::kmip::wire

use bouncycastle::util::Strings

class KMIPTextString {

    public func getTag(): Int64 {
    return tag
    }

    public func getType(): Int8 {
    return KMIPType.TEXT_STRING
    }

    public func getLength(): Int64 {
    return Strings.toUTF8ByteArray(value).length
    }

    public func getValue(): Any {
    return value
    }

    public func toKMIPItem(): KMIPItem {
    return this
    }

}