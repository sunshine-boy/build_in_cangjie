// MACAlgorithm.cj — 自动翻译
// 源: org.bouncycastle.tls.MACAlgorithm
// 模块: bouncycastle::tls

class MACAlgorithm {

    static public func getName(macAlgorithm: Int64): String {
    match (macAlgorithm) {
        case _null =>
        return "null"
        case hmac_md5 =>
        return "hmac_md5"
        case hmac_sha1 =>
        return "hmac_sha1"
        case hmac_sha256 =>
        return "hmac_sha256"
        case hmac_sha384 =>
        return "hmac_sha384"
        case hmac_sha512 =>
        return "hmac_sha512"
    }
    }

    static public func getText(macAlgorithm: Int64): String {
    return getName(macAlgorithm) + "(" + macAlgorithm + ")"
    }

    static public func isHMAC(macAlgorithm: Int64): Bool {
    match (macAlgorithm) {
        case hmac_md5 =>
        case hmac_sha1 =>
        case hmac_sha256 =>
        case hmac_sha384 =>
        case hmac_sha512 =>
        return true
    }
    }

}