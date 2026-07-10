// KeyUpdateRequest.cj — 自动翻译
// 源: org.bouncycastle.tls.KeyUpdateRequest
// 模块: bouncycastle::tls

class KeyUpdateRequest {

    static public func getName(keyUpdateRequest: Int16): String {
    match (keyUpdateRequest) {
        case update_not_requested =>
        return "update_not_requested"
        case update_requested =>
        return "update_requested"
    }
    }

    static public func getText(keyUpdateRequest: Int16): String {
    return getName(keyUpdateRequest) + "(" + keyUpdateRequest + ")"
    }

    static public func isValid(keyUpdateRequest: Int16): Bool {
    return keyUpdateRequest >= update_not_requested && keyUpdateRequest <= update_requested
    }

}