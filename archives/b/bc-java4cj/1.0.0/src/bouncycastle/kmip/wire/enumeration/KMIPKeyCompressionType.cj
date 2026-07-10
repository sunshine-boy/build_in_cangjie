// KMIPKeyCompressionType.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPKeyCompressionType
// 模块: bouncycastle::kmip::wire::enumeration

class KMIPKeyCompressionType {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPKeyCompressionType {
    for (kct in KMIPKeyCompressionType.values() {
        )        {
            if (kct.getValue() == value)
            {
                return kct;
            }
    }
    throw Error("Unknown key compression type value: " + value)
    }

}