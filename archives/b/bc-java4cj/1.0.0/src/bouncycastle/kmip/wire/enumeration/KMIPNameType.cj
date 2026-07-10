// KMIPNameType.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPNameType
// 模块: bouncycastle::kmip::wire::enumeration

class KMIPNameType {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPNameType {
    for (type in KMIPNameType.values() {
        )        {
            if (type.getValue() == value)
            {
                return type;
            }
    }
    throw Error("Unknown NameType value: " + value)
    }

}