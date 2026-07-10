// PublicKeyUtils.cj — 自动翻译
// 源: org.bouncycastle.bcpg.PublicKeyUtils
// 模块: bouncycastle::bcpg

class PublicKeyUtils {

    static public func isSigningAlgorithm(publicKeyAlgorithm: Int64): Bool {
    match (publicKeyAlgorithm) {
        case PublicKeyAlgorithmTags.RSA_GENERAL =>
        case PublicKeyAlgorithmTags.RSA_SIGN =>
        case PublicKeyAlgorithmTags.DSA =>
        case PublicKeyAlgorithmTags.ECDSA =>
        case PublicKeyAlgorithmTags.ELGAMAL_GENERAL =>
        case PublicKeyAlgorithmTags.EDDSA_LEGACY =>
        case PublicKeyAlgorithmTags.Ed25519 =>
        case PublicKeyAlgorithmTags.Ed448 =>
        return true
    }
    }

    static public func isEncryptionAlgorithm(publicKeyAlgorithm: Int64): Bool {
    match (publicKeyAlgorithm) {
        case PublicKeyAlgorithmTags.RSA_GENERAL =>
        case PublicKeyAlgorithmTags.RSA_ENCRYPT =>
        case PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT =>
        case PublicKeyAlgorithmTags.ECDH =>
        case PublicKeyAlgorithmTags.ELGAMAL_GENERAL =>
        case PublicKeyAlgorithmTags.DIFFIE_HELLMAN =>
        case PublicKeyAlgorithmTags.X25519 =>
        case PublicKeyAlgorithmTags.X448 =>
        return true
    }
    }

}