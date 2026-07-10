// KMIPCryptographicAlgorithm.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPCryptographicAlgorithm
// 模块: bouncycastle::kmip::wire::enumeration

class represents {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPCryptographicAlgorithm {
    for (algorithm in KMIPCryptographicAlgorithm.values() {
        )        {
            if (algorithm.value == value)
            {
                return algorithm;
            }
    }
    throw Error("Unknown cryptographic algorithm value: " + value)
    }

}