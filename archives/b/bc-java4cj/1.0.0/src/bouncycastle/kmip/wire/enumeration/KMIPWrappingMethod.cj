// KMIPWrappingMethod.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPWrappingMethod
// 模块: bouncycastle::kmip::wire::enumeration

class defines {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPWrappingMethod {
    for (method in KMIPWrappingMethod.values() {
        )        {
            if (method.value == value)
            {
                return method;
            }
    }
    throw Error("Invalid WrappingMethod value: " + value)
    }

}