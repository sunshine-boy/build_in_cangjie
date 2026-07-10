// KMIPInterval.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.KMIPInterval
// 模块: bouncycastle::kmip::wire

class KMIPInterval {

    public func getTag(): Int64 {
    return tag
    }

    public func getType(): Int8 {
    return KMIPType.INTERVAL
    }

    public func getLength(): Int64 {
    return 4
    }

    public func getValue(): Any {
    return Int64(value)
    }

    public func toKMIPItem(): KMIPItem {
    return this
    }

}