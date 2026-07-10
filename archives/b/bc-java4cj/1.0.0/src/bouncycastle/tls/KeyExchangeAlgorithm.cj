// KeyExchangeAlgorithm.cj — 自动翻译
// 源: org.bouncycastle.tls.KeyExchangeAlgorithm
// 模块: bouncycastle::tls

class KeyExchangeAlgorithm {

    static public func isAnonymous(keyExchangeAlgorithm: Int64): Bool {
    match (keyExchangeAlgorithm) {
        case DH_anon =>
        case DH_anon_EXPORT =>
        case ECDH_anon =>
        return true
    }
    }

}