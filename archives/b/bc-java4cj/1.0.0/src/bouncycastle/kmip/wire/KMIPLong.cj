// KMIPLong.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.KMIPLong
// 模块: bouncycastle::kmip::wire

class KMIPLong {

    public func getTag(): Int64 {
    return tag
    }

    public func getType(): Int8 {
    return KMIPType.LONG_INTEGER
    }

    public func getLength(): Int64 {
    return 8
    }

    public func getValue(): Any {
    return Int64(value)
    }

    public func toKMIPItem(): KMIPItem {
    return this
    }

}