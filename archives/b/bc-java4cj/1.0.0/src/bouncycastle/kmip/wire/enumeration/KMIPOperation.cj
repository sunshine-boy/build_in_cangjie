// KMIPOperation.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPOperation
// 模块: bouncycastle::kmip::wire::enumeration

class KMIPOperation {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPOperation {
    for (op in values() {
        )        {
            if (op.value == value)
            {
                return op;
            }
    }
    throw Error("Invalid Operation value: " + value)
    }

    public func toString(): String {
    return format("%s (0x%08X)", name(), value)
    }

}