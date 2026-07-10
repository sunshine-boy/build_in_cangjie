// NameType.cj — 自动翻译
// 源: org.bouncycastle.tls.NameType
// 模块: bouncycastle::tls

class NameType {

    static public func getName(nameType: Int16): String {
    match (nameType) {
        case host_name =>
        return "host_name"
    }
    }

    static public func getText(nameType: Int16): String {
    return getName(nameType) + "(" + nameType + ")"
    }

    static public func isRecognized(nameType: Int16): Bool {
    return host_name == nameType
    }

    static public func isValid(nameType: Int16): Bool {
    return TlsUtils.isValidUint8(nameType)
    }

}