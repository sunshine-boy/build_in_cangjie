// KMIPInteger.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.KMIPInteger
// 模块: bouncycastle::kmip::wire

use bouncycastle::util::Integers

class KMIPInteger {

    public func getTag(): Int64 {
    return tag
    }

    public func getType(): Int8 {
    return KMIPType.INTEGER
    }

    public func getLength(): Int64 {
    return 4
    }

    public func getValue(): Any {
    return value
    }

    public func toKMIPItem(): KMIPItem {
    return this
    }

}