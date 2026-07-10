// CachedInformationType.cj — 自动翻译
// 源: org.bouncycastle.tls.CachedInformationType
// 模块: bouncycastle::tls

class CachedInformationType {

    static public func getName(cachedInformationType: Int16): String {
    match (cachedInformationType) {
        case cert =>
        return "cert"
        case cert_req =>
        return "cert_req"
    }
    }

    static public func getText(cachedInformationType: Int16): String {
    return getName(cachedInformationType) + "(" + cachedInformationType + ")"
    }

}