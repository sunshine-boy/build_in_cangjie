// ContentType.cj — 自动翻译
// 源: org.bouncycastle.tls.ContentType
// 模块: bouncycastle::tls

class ContentType {

    static public func getName(contentType: Int16): String {
    match (contentType) {
        case alert =>
        return "alert"
        case application_data =>
        return "application_data"
        case change_cipher_spec =>
        return "change_cipher_spec"
        case handshake =>
        return "handshake"
        case heartbeat =>
        return "heartbeat"
        case tls12_cid =>
        return "tls12_cid"
    }
    }

    static public func getText(contentType: Int16): String {
    return getName(contentType) + "(" + contentType + ")"
    }

}