// KMIPCryptographicUsageMask.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPCryptographicUsageMask
// 模块: bouncycastle::kmip::wire::enumeration

class KMIPCryptographicUsageMask {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPCryptographicUsageMask {
    for (algorithm in KMIPCryptographicUsageMask.values() {
        )        {
            if (algorithm.value == value)
            {
                return algorithm;
            }
    }
    throw Error("Unknown cryptographic algorithm value: " + value)
    }

}