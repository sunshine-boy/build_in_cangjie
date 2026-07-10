// KMIPBigInteger.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.KMIPBigInteger
// 模块: bouncycastle::kmip::wire

use std::math

class KMIPBigInteger {

    public func getTag(): Int64 {
    return tag
    }

    public func getType(): Int8 {
    return KMIPType.BIG_INTEGER
    }

    public func getLength(): Int64 {
    let length: Int64 = value.toByteArray().length
    if (length % 8 == 0) {
        return length
    }
    return length + (8 - (length % 8))
    }

    public func getValue(): BigInt {
    return value
    }

    public func toKMIPItem(): KMIPItem {
    return this
    }

}