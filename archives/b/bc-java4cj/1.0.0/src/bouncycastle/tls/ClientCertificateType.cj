// ClientCertificateType.cj — 自动翻译
// 源: org.bouncycastle.tls.ClientCertificateType
// 模块: bouncycastle::tls

class ClientCertificateType {

    static public func getName(clientCertificateType: Int16): String {
    match (clientCertificateType) {
        case rsa_sign =>
        return "rsa_sign"
        case dss_sign =>
        return "dss_sign"
        case rsa_fixed_dh =>
        return "rsa_fixed_dh"
        case dss_fixed_dh =>
        return "dss_fixed_dh"
        case rsa_ephemeral_dh_RESERVED =>
        return "rsa_ephemeral_dh_RESERVED"
        case dss_ephemeral_dh_RESERVED =>
        return "dss_ephemeral_dh_RESERVED"
        case fortezza_dms_RESERVED =>
        return "fortezza_dms_RESERVED"
        case ecdsa_sign =>
        return "ecdsa_sign"
        case rsa_fixed_ecdh =>
        return "rsa_fixed_ecdh"
        case ecdsa_fixed_ecdh =>
        return "ecdsa_fixed_ecdh"
        case gost_sign256 =>
        return "gost_sign256"
        case gost_sign512 =>
        return "gost_sign512"
    }
    }

    static public func getText(clientCertificateType: Int16): String {
    return getName(clientCertificateType) + "(" + clientCertificateType + ")"
    }

}