// KMIPDateTime.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.KMIPDateTime
// 模块: bouncycastle::kmip::wire

use std::collection

class KMIPDateTime {

    public func getTag(): Int64 {
    return tag
    }

    public func getType(): Int8 {
    return KMIPType.DATE_TIME
    }

    public func getLength(): Int64 {
    return 8
    }

    public func getValue(): Any {
    return Date(value)
    }

    public func toKMIPItem(): KMIPItem {
    return this
    }

}