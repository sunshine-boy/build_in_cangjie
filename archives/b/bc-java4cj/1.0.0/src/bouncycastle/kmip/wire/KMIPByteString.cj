// KMIPByteString.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.KMIPByteString
// 模块: bouncycastle::kmip::wire

use bouncycastle::util::Arrays

class KMIPByteString {

    public func getTag(): Int64 {
    return tag
    }

    public func getType(): Int8 {
    return KMIPType.BYTE_STRING
    }

    public func getLength(): Int64 {
    return value.size
    }

    public func getValue(): Any {
    return value
    }

    public func toKMIPItem(): KMIPItem {
    return this
    }

}