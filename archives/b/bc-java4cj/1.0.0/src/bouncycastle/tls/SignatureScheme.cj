// SignatureScheme.cj — 自动翻译
// 源: org.bouncycastle.tls.SignatureScheme
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::CryptoHashAlgorithm
use bouncycastle::tls::crypto::TlsCryptoUtils

class SignatureScheme {

    static public func from(sigAndHashAlg: SignatureAndHashAlgorithm): Int64 {
    if (null == sigAndHashAlg)        {
            throw new NullPointerException() {
    }
    return from(sigAndHashAlg.getHash(), sigAndHashAlg.getSignature())
    }

    static public func getCryptoHashAlgorithm(signatureScheme: Int64): Int64 {
    match (signatureScheme)        {
        case ed25519:
        case ed448:
        case mldsa44:
        case mldsa65:
        case mldsa87:
        case DRAFT_slhdsa_sha2_128s:
        case DRAFT_slhdsa_sha2_128f:
        case DRAFT_slhdsa_sha2_192s:
        case DRAFT_slhdsa_sha2_192f:
        case DRAFT_slhdsa_sha2_256s:
        case DRAFT_slhdsa_sha2_256f:
        case DRAFT_slhdsa_shake_128s:
        case DRAFT_slhdsa_shake_128f:
        case DRAFT_slhdsa_shake_192s:
        case DRAFT_slhdsa_shake_192f:
        case DRAFT_slhdsa_shake_256s:
        case DRAFT_slhdsa_shake_256f:
            return -1;
        case ecdsa_brainpoolP256r1tls13_sha256:
        case rsa_pss_pss_sha256:
        case rsa_pss_rsae_sha256:
            return CryptoHashAlgorithm.sha256;
        case ecdsa_brainpoolP384r1tls13_sha384:
        case rsa_pss_pss_sha384:
        case rsa_pss_rsae_sha384:
            return CryptoHashAlgorithm.sha384;
        case ecdsa_brainpoolP512r1tls13_sha512:
        case rsa_pss_pss_sha512:
        case rsa_pss_rsae_sha512:
            return CryptoHashAlgorithm.sha512;
        case sm2sig_sm3:
            return CryptoHashAlgorithm.sm3;
        default:
        {
            short hashAlgorithm = getHashAlgorithm(signatureScheme);
            if (HashAlgorithm.Intrinsic == hashAlgorithm || !HashAlgorithm.isRecognized(hashAlgorithm))
            {
                return -1;
            }
            return TlsCryptoUtils.getHash(hashAlgorithm) {
    }
    }

    static public func getName(signatureScheme: Int64): String {
    match (signatureScheme) {
        case rsa_pkcs1_sha1 =>
        return "rsa_pkcs1_sha1"
        case ecdsa_sha1 =>
        return "ecdsa_sha1"
        case rsa_pkcs1_sha256 =>
        return "rsa_pkcs1_sha256"
        case rsa_pkcs1_sha384 =>
        return "rsa_pkcs1_sha384"
        case rsa_pkcs1_sha512 =>
        return "rsa_pkcs1_sha512"
        case ecdsa_secp256r1_sha256 =>
        return "ecdsa_secp256r1_sha256"
        case ecdsa_secp384r1_sha384 =>
        return "ecdsa_secp384r1_sha384"
        case ecdsa_secp521r1_sha512 =>
        return "ecdsa_secp521r1_sha512"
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
        case sm2sig_sm3 =>
        return "sm2sig_sm3"
        case mldsa44 =>
        return "mldsa44"
        case mldsa65 =>
        return "mldsa65"
        case mldsa87 =>
        return "mldsa87"
        case DRAFT_slhdsa_sha2_128s =>
        return "slhdsa_sha2_128s"
        case DRAFT_slhdsa_sha2_128f =>
        return "slhdsa_sha2_128f"
        case DRAFT_slhdsa_sha2_192s =>
        return "slhdsa_sha2_192s"
        case DRAFT_slhdsa_sha2_192f =>
        return "slhdsa_sha2_192f"
        case DRAFT_slhdsa_sha2_256s =>
        return "slhdsa_sha2_256s"
        case DRAFT_slhdsa_sha2_256f =>
        return "slhdsa_sha2_256f"
        case DRAFT_slhdsa_shake_128s =>
        return "slhdsa_shake_128s"
        case DRAFT_slhdsa_shake_128f =>
        return "slhdsa_shake_128f"
        case DRAFT_slhdsa_shake_192s =>
        return "slhdsa_shake_192s"
        case DRAFT_slhdsa_shake_192f =>
        return "slhdsa_shake_192f"
        case DRAFT_slhdsa_shake_256s =>
        return "slhdsa_shake_256s"
        case DRAFT_slhdsa_shake_256f =>
        return "slhdsa_shake_256f"
    }
    }

    static public func getNamedGroup(signatureScheme: Int64): Int64 {
    match (signatureScheme) {
        case ecdsa_brainpoolP256r1tls13_sha256 =>
        return NamedGroup.brainpoolP256r1tls13
        case ecdsa_brainpoolP384r1tls13_sha384 =>
        return NamedGroup.brainpoolP384r1tls13
        case ecdsa_brainpoolP512r1tls13_sha512 =>
        return NamedGroup.brainpoolP512r1tls13
        case ecdsa_secp256r1_sha256 =>
        return NamedGroup.secp256r1
        case ecdsa_secp384r1_sha384 =>
        return NamedGroup.secp384r1
        case ecdsa_secp521r1_sha512 =>
        return NamedGroup.secp521r1
        case sm2sig_sm3 =>
        return NamedGroup.curveSM2
    }
    }

    static public func getRSAPSSCryptoHashAlgorithm(signatureScheme: Int64): Int64 {
    match (signatureScheme) {
        case rsa_pss_pss_sha256 =>
        case rsa_pss_rsae_sha256 =>
        return CryptoHashAlgorithm.sha256
        case rsa_pss_pss_sha384 =>
        case rsa_pss_rsae_sha384 =>
        return CryptoHashAlgorithm.sha384
        case rsa_pss_pss_sha512 =>
        case rsa_pss_rsae_sha512 =>
        return CryptoHashAlgorithm.sha512
    }
    }

    static public func getHashAlgorithm(signatureScheme: Int64): Int16 {
    return ((signatureScheme >>> 8) & 0xFF).toInt16()
    }

    static public func getSignatureAlgorithm(signatureScheme: Int64): Int16 {
    return (signatureScheme & 0xFF).toInt16()
    }

    static public func getSignatureAndHashAlgorithm(signatureScheme: Int64): SignatureAndHashAlgorithm {
    match (signatureScheme)        {
        case ed25519:
            return SignatureAndHashAlgorithm.ed25519;
        case ed448:
            return SignatureAndHashAlgorithm.ed448;
        case mldsa44:
            return SignatureAndHashAlgorithm.mldsa44;
        case mldsa65:
            return SignatureAndHashAlgorithm.mldsa65;
        case mldsa87:
            return SignatureAndHashAlgorithm.mldsa87;
        case DRAFT_slhdsa_sha2_128s:
            return SignatureAndHashAlgorithm.slhdsa_sha2_128s;
        case DRAFT_slhdsa_sha2_128f:
            return SignatureAndHashAlgorithm.slhdsa_sha2_128f;
        case DRAFT_slhdsa_sha2_192s:
            return SignatureAndHashAlgorithm.slhdsa_sha2_192s;
        case DRAFT_slhdsa_sha2_192f:
            return SignatureAndHashAlgorithm.slhdsa_sha2_192f;
        case DRAFT_slhdsa_sha2_256s:
            return SignatureAndHashAlgorithm.slhdsa_sha2_256s;
        case DRAFT_slhdsa_sha2_256f:
            return SignatureAndHashAlgorithm.slhdsa_sha2_256f;
        case DRAFT_slhdsa_shake_128s:
            return SignatureAndHashAlgorithm.slhdsa_shake_128s;
        case DRAFT_slhdsa_shake_128f:
            return SignatureAndHashAlgorithm.slhdsa_shake_128f;
        case DRAFT_slhdsa_shake_192s:
            return SignatureAndHashAlgorithm.slhdsa_shake_192s;
        case DRAFT_slhdsa_shake_192f:
            return SignatureAndHashAlgorithm.slhdsa_shake_192f;
        case DRAFT_slhdsa_shake_256s:
            return SignatureAndHashAlgorithm.slhdsa_shake_256s;
        case DRAFT_slhdsa_shake_256f:
            return SignatureAndHashAlgorithm.slhdsa_shake_256f;
        case sm2sig_sm3:
            return SignatureAndHashAlgorithm.sm2sig_sm3;
        default:
            return SignatureAndHashAlgorithm.getInstance(
                getHashAlgorithm(signatureScheme),
                getSignatureAlgorithm(signatureScheme)) {
    }
    }

    static public func getText(signatureScheme: Int64): String {
    return getName(signatureScheme) + "(0x" + signatureScheme.toHexString() + ")"
    }

    static public func isPrivate(signatureScheme: Int64): Bool {
    return (signatureScheme >>> 9) == 0xFE
    }

    static public func isECDSA(signatureScheme: Int64): Bool {
    match (signatureScheme)        {
        case ecdsa_brainpoolP256r1tls13_sha256:
        case ecdsa_brainpoolP384r1tls13_sha384:
        case ecdsa_brainpoolP512r1tls13_sha512:
            return true;
        default:
            return SignatureAlgorithm.ecdsa == getSignatureAlgorithm(signatureScheme) {
    }
    }

    static public func isMLDSA(signatureScheme: Int64): Bool {
    match (signatureScheme) {
        case mldsa44 =>
        case mldsa65 =>
        case mldsa87 =>
        return true
    }
    }

    static public func isRSAPSS(signatureScheme: Int64): Bool {
    match (signatureScheme) {
        case rsa_pss_rsae_sha256 =>
        case rsa_pss_rsae_sha384 =>
        case rsa_pss_rsae_sha512 =>
        case rsa_pss_pss_sha256 =>
        case rsa_pss_pss_sha384 =>
        case rsa_pss_pss_sha512 =>
        return true
    }
    }

    static public func isSLHDSA(signatureScheme: Int64): Bool {
    match (signatureScheme) {
        case DRAFT_slhdsa_sha2_128s =>
        case DRAFT_slhdsa_sha2_128f =>
        case DRAFT_slhdsa_sha2_192s =>
        case DRAFT_slhdsa_sha2_192f =>
        case DRAFT_slhdsa_sha2_256s =>
        case DRAFT_slhdsa_sha2_256f =>
        case DRAFT_slhdsa_shake_128s =>
        case DRAFT_slhdsa_shake_128f =>
        case DRAFT_slhdsa_shake_192s =>
        case DRAFT_slhdsa_shake_192f =>
        case DRAFT_slhdsa_shake_256s =>
        case DRAFT_slhdsa_shake_256f =>
        return true
    }
    }

}