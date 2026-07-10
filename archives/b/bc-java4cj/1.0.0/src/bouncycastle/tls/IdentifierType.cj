// IdentifierType.cj — 自动翻译
// 源: org.bouncycastle.tls.IdentifierType
// 模块: bouncycastle::tls

class IdentifierType {

    static public func getName(identifierType: Int16): String {
    match (identifierType) {
        case pre_agreed =>
        return "pre_agreed"
        case key_sha1_hash =>
        return "key_sha1_hash"
        case x509_name =>
        return "x509_name"
        case cert_sha1_hash =>
        return "cert_sha1_hash"
    }
    }

    static public func getText(identifierType: Int16): String {
    return getName(identifierType) + "(" + identifierType + ")"
    }

}