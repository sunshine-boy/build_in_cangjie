// KMIPEncodingOption.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPEncodingOption
// 模块: bouncycastle::kmip::wire::enumeration

class defines {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPEncodingOption {
    for (algorithm in KMIPEncodingOption.values() {
        )        {
            if (algorithm.value == value)
            {
                return algorithm;
            }
    }
    throw Error("Unknown encoding option value: " + value)
    }

}