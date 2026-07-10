// KMIPPaddingMethod.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPPaddingMethod
// 模块: bouncycastle::kmip::wire::enumeration

class represents {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPPaddingMethod {
    for (method in KMIPPaddingMethod.values() {
        )        {
            if (method.value == value)
            {
                return method;
            }
    }
    throw Error("Unknown padding method value: " + value)
    }

}