// KMIPKeyWrapType.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPKeyWrapType
// 模块: bouncycastle::kmip::wire::enumeration

class KMIPKeyWrapType {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPKeyWrapType {
    for (type in KMIPKeyWrapType.values() {
        )        {
            if (type.getValue() == value)
            {
                return type;
            }
    }
    throw Error("Unknown NameType value: " + value)
    }

}