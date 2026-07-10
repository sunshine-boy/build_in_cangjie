// KMIPHashingAlgorithm.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPHashingAlgorithm
// 模块: bouncycastle::kmip::wire::enumeration

class represents {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPHashingAlgorithm {
    for (algorithm in KMIPHashingAlgorithm.values() {
        )        {
            if (algorithm.value == value)
            {
                return algorithm;
            }
    }
    throw Error("Unknown hashing algorithm value: " + value)
    }

}