// KMIPResultReason.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPResultReason
// 模块: bouncycastle::kmip::wire::enumeration

class KMIPResultReason {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPResultReason {
    for (algorithm in KMIPResultReason.values() {
        )        {
            if (algorithm.value == value)
            {
                return algorithm;
            }
    }
    throw Error("Unknown cryptographic algorithm value: " + value)
    }

}