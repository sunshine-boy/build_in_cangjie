// KMIPBoolean.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.KMIPBoolean
// 模块: bouncycastle::kmip::wire

class KMIPBoolean {

    public func getTag(): Int64 {
    return tag
    }

    public func getType(): Int8 {
    return KMIPType.BOOLEAN
    }

    public func getLength(): Int64 {
    return 8
    }

    public func getValue(): Any {
    return (if(value) { Boolean.TRUE } else { Boolean.FALSE })
    }

    public func toKMIPItem(): KMIPItem {
    return this
    }

}