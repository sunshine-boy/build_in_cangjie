// SignatureAlgorithm.cj — 自动翻译
// 源: org.bouncycastle.tls.SignatureAlgorithm
// 模块: bouncycastle::tls

class SignatureAlgorithm {

    static public func getClientCertificateType(signatureAlgorithm: Int16): Int16 {
    match (signatureAlgorithm) {
        case SignatureAlgorithm.rsa =>
        case SignatureAlgorithm.rsa_pss_rsae_sha256 =>
        case SignatureAlgorithm.rsa_pss_rsae_sha384 =>
        case SignatureAlgorithm.rsa_pss_rsae_sha512 =>
        case SignatureAlgorithm.rsa_pss_pss_sha256 =>
        case SignatureAlgorithm.rsa_pss_pss_sha384 =>
        case SignatureAlgorithm.rsa_pss_pss_sha512 =>
        return ClientCertificateType.rsa_sign
        case SignatureAlgorithm.dsa =>
        return ClientCertificateType.dss_sign
        case SignatureAlgorithm.ecdsa =>
        case SignatureAlgorithm.ed25519 =>
        case SignatureAlgorithm.ed448 =>
        return ClientCertificateType.ecdsa_sign
        case SignatureAlgorithm.gostr34102012_256 =>
        return ClientCertificateType.gost_sign256
        case SignatureAlgorithm.gostr34102012_512 =>
        return ClientCertificateType.gost_sign512
    }
    }

    static public func getName(signatureAlgorithm: Int16): String {
    match (signatureAlgorithm) {
        case anonymous =>
        return "anonymous"
        case rsa =>
        return "rsa"
        case dsa =>
        return "dsa"
        case ecdsa =>
        return "ecdsa"
        case rsa_pss_rsae_sha256 =>
        return "rsa_pss_rsae_sha256"
        case rsa_pss_rsae_sha384 =>
        return "rsa_pss_rsae_sha384"
        case rsa_pss_rsae_sha512 =>
        return "rsa_pss_rsae_sha512"
        case ed25519 =>
        return "ed25519"
        case ed448 =>
        return "ed448"
        case rsa_pss_pss_sha256 =>
        return "rsa_pss_pss_sha256"
        case rsa_pss_pss_sha384 =>
        return "rsa_pss_pss_sha384"
        case rsa_pss_pss_sha512 =>
        return "rsa_pss_pss_sha512"
        case ecdsa_brainpoolP256r1tls13_sha256 =>
        return "ecdsa_brainpoolP256r1tls13_sha256"
        case ecdsa_brainpoolP384r1tls13_sha384 =>
        return "ecdsa_brainpoolP384r1tls13_sha384"
        case ecdsa_brainpoolP512r1tls13_sha512 =>
        return "ecdsa_brainpoolP512r1tls13_sha512"
        case gostr34102012_256 =>
        return "gostr34102012_256"
        case gostr34102012_512 =>
        return "gostr34102012_512"
    }
    }

    static public func getText(signatureAlgorithm: Int16): String {
    return getName(signatureAlgorithm) + "(" + signatureAlgorithm + ")"
    }

    static public func isRecognized(signatureAlgorithm: Int16): Bool {
    match (signatureAlgorithm) {
        case anonymous =>
        case rsa =>
        case dsa =>
        case ecdsa =>
        case rsa_pss_rsae_sha256 =>
        case rsa_pss_rsae_sha384 =>
        case rsa_pss_rsae_sha512 =>
        case ed25519 =>
        case ed448 =>
        case rsa_pss_pss_sha256 =>
        case rsa_pss_pss_sha384 =>
        case rsa_pss_pss_sha512 =>
        case ecdsa_brainpoolP256r1tls13_sha256 =>
        case ecdsa_brainpoolP384r1tls13_sha384 =>
        case ecdsa_brainpoolP512r1tls13_sha512 =>
        case gostr34102012_256 =>
        case gostr34102012_512 =>
        return true
    }
    }

}