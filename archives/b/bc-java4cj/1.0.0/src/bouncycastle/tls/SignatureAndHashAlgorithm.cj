// SignatureAndHashAlgorithm.cj — 自动翻译
// 源: org.bouncycastle.tls.SignatureAndHashAlgorithm
// 模块: bouncycastle::tls

use std::io

class SignatureAndHashAlgorithm {

    static public func getInstance(hashAlgorithm: Int16, signatureAlgorithm: Int16): SignatureAndHashAlgorithm {
    match (hashAlgorithm)        {
        case HashAlgorithm.Intrinsic:
            return getInstanceIntrinsic(signatureAlgorithm);
        default:
            return create(hashAlgorithm, signatureAlgorithm) {
    }
    }

    static public func getInstanceIntrinsic(signatureAlgorithm: Int16): SignatureAndHashAlgorithm {
    match (signatureAlgorithm)        {
        case SignatureAlgorithm.ed25519:
            return ed25519;
        case SignatureAlgorithm.ed448:
            return ed448;
        case SignatureAlgorithm.gostr34102012_256:
            return gostr34102012_256;
        case SignatureAlgorithm.gostr34102012_512:
            return gostr34102012_512;
        case SignatureAlgorithm.rsa_pss_rsae_sha256:
            return rsa_pss_rsae_sha256;
        case SignatureAlgorithm.rsa_pss_rsae_sha384:
            return rsa_pss_rsae_sha384;
        case SignatureAlgorithm.rsa_pss_rsae_sha512:
            return rsa_pss_rsae_sha512;
        case SignatureAlgorithm.rsa_pss_pss_sha256:
            return rsa_pss_pss_sha256;
        case SignatureAlgorithm.rsa_pss_pss_sha384:
            return rsa_pss_pss_sha384;
        case SignatureAlgorithm.rsa_pss_pss_sha512:
            return rsa_pss_pss_sha512;
        case SignatureAlgorithm.ecdsa_brainpoolP256r1tls13_sha256:
            return ecdsa_brainpoolP256r1tls13_sha256;
        case SignatureAlgorithm.ecdsa_brainpoolP384r1tls13_sha384:
            return ecdsa_brainpoolP384r1tls13_sha384;
        case SignatureAlgorithm.ecdsa_brainpoolP512r1tls13_sha512:
            return ecdsa_brainpoolP512r1tls13_sha512;
        default:
            return create(HashAlgorithm.Intrinsic, signatureAlgorithm) {
    }
    }

    static public func create(signatureScheme: Int64): SignatureAndHashAlgorithm {
    let hashAlgorithm: Int16 = SignatureScheme.getHashAlgorithm(signatureScheme)
    let signatureAlgorithm: Int16 = SignatureScheme.getSignatureAlgorithm(signatureScheme)
    return create(hashAlgorithm, signatureAlgorithm)
    }

    public func getHash(): Int16 {
    return hash
    }

    public func getSignature(): Int16 {
    return signature
    }

    public func encode(output: OutputStream) {
    TlsUtils.writeUint8(getHash(), output)
    TlsUtils.writeUint8(getSignature(), output)
    }

    static public func parse(input: InputStream): SignatureAndHashAlgorithm {
    let hash: Int16 = TlsUtils.readUint8(input)
    let signature: Int16 = TlsUtils.readUint8(input)
    return getInstance(hash, signature)
    }

    public func equals(obj: Any): Bool {
    if (!(obj instanceof SignatureAndHashAlgorithm)) {
        return false
    }
    let other: SignatureAndHashAlgorithm = (obj as SignatureAndHashAlgorithm)
    return other.getHash() == getHash() && other.getSignature() == getSignature()
    }

    public func hashCode(): Int64 {
    return (getHash() << 16) | getSignature()
    }

    public func toString(): String {
    return "{" + HashAlgorithm.getText(hash) + "," + SignatureAlgorithm.getText(signature) + "}"
    }

}