// CipherSuite.cj — 自动翻译
// 源: org.bouncycastle.tls.CipherSuite
// 模块: bouncycastle::tls

class CipherSuite {

    static public func isSCSV(cipherSuite: Int64): Bool {
    match (cipherSuite) {
        case TLS_EMPTY_RENEGOTIATION_INFO_SCSV =>
        case TLS_FALLBACK_SCSV =>
        return true
    }
    }

}