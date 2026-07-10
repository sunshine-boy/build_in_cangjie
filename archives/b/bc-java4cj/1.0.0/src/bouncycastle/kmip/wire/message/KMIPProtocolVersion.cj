// KMIPProtocolVersion.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPProtocolVersion
// 模块: bouncycastle::kmip::wire::message

class represents {

    public func getMajorVersion(): Int64 {
    return majorVersion
    }

    public func getMinorVersion(): Int64 {
    return minorVersion
    }

    public func isCompatibleWith(other: KMIPProtocolVersion): Bool {
    return this.majorVersion == other.majorVersion && this.minorVersion >= other.minorVersion
    }

    public func toString(): String {
    return "ProtocolVersion " + majorVersion + "." + minorVersion
    }

}