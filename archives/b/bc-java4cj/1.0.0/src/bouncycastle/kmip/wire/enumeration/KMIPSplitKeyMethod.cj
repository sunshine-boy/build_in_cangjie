// KMIPSplitKeyMethod.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPSplitKeyMethod
// 模块: bouncycastle::kmip::wire::enumeration

class KMIPSplitKeyMethod {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPSplitKeyMethod {
    for (method in KMIPSplitKeyMethod.values() {
        )        {
            if (method.getValue() == value)
            {
                return method;
            }
    }
    throw Error("No SplitKeyMethod found for value: " + value)
    }

    public func isPolynomial(): Bool {
    return this == PolynomialSharingGF2_16 ||            this == PolynomialSharingPrimeField ||            this == PolynomialSharingGF2_8
    }

}