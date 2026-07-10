// KMIPResultStatus.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.enumeration.KMIPResultStatus
// 模块: bouncycastle::kmip::wire::enumeration

class KMIPResultStatus {

    public func getValue(): Int64 {
    return value
    }

    static public func fromValue(value: Int64): KMIPResultStatus {
    for (status in KMIPResultStatus.values() {
        )        {
            if (status.getValue() == value)
            {
                return status;
            }
    }
    throw new IllegalArgumentException("Unknown result status value: " + value.toHexString())
    }

    public func toString(): String {
    return name() + "(0x" + value.toHexString() + ")"
    }

}