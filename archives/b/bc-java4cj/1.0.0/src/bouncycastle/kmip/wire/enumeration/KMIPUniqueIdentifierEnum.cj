// KMIPUniqueIdentifierEnum.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPUniqueIdentifierEnum
// 模块: bouncycastle::kmip::wire::enumeration

class KMIPUniqueIdentifierEnum {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPUniqueIdentifierEnum {
    for (identifier in KMIPUniqueIdentifierEnum.values() {
        )        {
            if (identifier.value == value)
            {
                return identifier;
            }
    }
    throw Error("Unknown Unique Identifier value: " + value)
    }

}