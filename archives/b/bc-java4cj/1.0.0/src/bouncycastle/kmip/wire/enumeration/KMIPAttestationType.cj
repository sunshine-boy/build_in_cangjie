// KMIPAttestationType.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPAttestationType
// 模块: bouncycastle::kmip::wire::enumeration

class KMIPAttestationType {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPAttestationType {
    for (type in KMIPAttestationType.values() {
        )        {
            if (type.getValue() == value)
            {
                return type;
            }
    }
    throw Error("Unknown attestation type value: " + value)
    }

}