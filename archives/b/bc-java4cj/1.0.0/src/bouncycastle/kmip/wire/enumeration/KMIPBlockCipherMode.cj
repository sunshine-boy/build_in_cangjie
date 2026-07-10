// KMIPBlockCipherMode.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPBlockCipherMode
// 模块: bouncycastle::kmip::wire::enumeration

class represents {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPBlockCipherMode {
    for (mode in KMIPBlockCipherMode.values() {
        )        {
            if (mode.value == value)
            {
                return mode;
            }
    }
    throw Error("Unknown block cipher mode value: " + value)
    }

}