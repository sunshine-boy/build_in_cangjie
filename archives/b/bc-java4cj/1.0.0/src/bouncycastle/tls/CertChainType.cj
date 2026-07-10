// CertChainType.cj — 自动翻译
// 源: org.bouncycastle.tls.CertChainType
// 模块: bouncycastle::tls

class CertChainType {

    static public func getName(certChainType: Int16): String {
    match (certChainType) {
        case individual_certs =>
        return "individual_certs"
        case pkipath =>
        return "pkipath"
    }
    }

    static public func getText(certChainType: Int16): String {
    return getName(certChainType) + "(" + certChainType + ")"
    }

    static public func isValid(certChainType: Int16): Bool {
    return certChainType >= individual_certs && certChainType <= pkipath
    }

}