// KMIPKeyFormatType.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPKeyFormatType
// 模块: bouncycastle::kmip::wire::enumeration

class KMIPKeyFormatType {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPKeyFormatType {
    for (kft in KMIPKeyFormatType.values() {
        )        {
            if (kft.getValue() == value)
            {
                return kft;
            }
    }
    throw Error("Unknown key format type value: " + value)
    }

}