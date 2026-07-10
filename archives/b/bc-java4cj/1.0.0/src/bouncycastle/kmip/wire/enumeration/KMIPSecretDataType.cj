// KMIPSecretDataType.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPSecretDataType
// 模块: bouncycastle::kmip::wire::enumeration

class KMIPSecretDataType {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPSecretDataType {
    for (type in KMIPSecretDataType.values() {
        )        {
            if (type.getValue() == value)
            {
                return type;
            }
    }
    throw Error("No SecretDataType found for value: " + value)
    }

}