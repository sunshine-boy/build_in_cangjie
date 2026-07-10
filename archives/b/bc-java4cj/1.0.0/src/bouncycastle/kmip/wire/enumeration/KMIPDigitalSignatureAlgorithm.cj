// KMIPDigitalSignatureAlgorithm.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPDigitalSignatureAlgorithm
// 模块: bouncycastle::kmip::wire::enumeration

class represents {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPDigitalSignatureAlgorithm {
    for (algorithm in KMIPDigitalSignatureAlgorithm.values() {
        )        {
            if (algorithm.value == value)
            {
                return algorithm;
            }
    }
    throw Error("Unknown digital signature algorithm value: " + value)
    }

}