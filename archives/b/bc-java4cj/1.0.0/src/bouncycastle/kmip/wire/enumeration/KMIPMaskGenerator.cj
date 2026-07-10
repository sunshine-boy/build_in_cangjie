// KMIPMaskGenerator.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPMaskGenerator
// 模块: bouncycastle::kmip::wire::enumeration

class KMIPMaskGenerator {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPMaskGenerator {
    for (mg in KMIPMaskGenerator.values() {
        )        {
            if (mg.value == value)
            {
                return mg;
            }
    }
    throw Error("Unknown mask generator value: " + value)
    }

}