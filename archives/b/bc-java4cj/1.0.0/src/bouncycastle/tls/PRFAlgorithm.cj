// PRFAlgorithm.cj — 自动翻译
// 源: org.bouncycastle.tls.PRFAlgorithm
// 模块: bouncycastle::tls

class PRFAlgorithm {

    static public func getName(prfAlgorithm: Int64): String {
    match (prfAlgorithm) {
        case ssl_prf_legacy =>
        return "ssl_prf_legacy"
        case tls_prf_legacy =>
        return "tls_prf_legacy"
        case tls_prf_sha256 =>
        return "tls_prf_sha256"
        case tls_prf_sha384 =>
        return "tls_prf_sha384"
        case tls13_hkdf_sha256 =>
        return "tls13_hkdf_sha256"
        case tls13_hkdf_sha384 =>
        return "tls13_hkdf_sha384"
        case tls13_hkdf_sm3 =>
        return "tls13_hkdf_sm3"
        case tls_prf_gostr3411_2012_256 =>
        return "tls_prf_gostr3411_2012_256"
    }
    }

    static public func getText(prfAlgorithm: Int64): String {
    return getName(prfAlgorithm) + "(" + prfAlgorithm + ")"
    }

}