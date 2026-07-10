// PskKeyExchangeMode.cj — 自动翻译
// 源: org.bouncycastle.tls.PskKeyExchangeMode
// 模块: bouncycastle::tls

class PskKeyExchangeMode {

    static public func getName(pskKeyExchangeMode: Int16): String {
    match (pskKeyExchangeMode) {
        case psk_ke =>
        return "psk_ke"
        case psk_dhe_ke =>
        return "psk_dhe_ke"
    }
    }

    static public func getText(pskKeyExchangeMode: Int16): String {
    return getName(pskKeyExchangeMode) + "(" + pskKeyExchangeMode + ")"
    }

    static public func isRecognized(pskKeyExchangeMode: Int16): Bool {
    match (pskKeyExchangeMode) {
        case psk_ke =>
        case psk_dhe_ke =>
        return true
    }
    }

}