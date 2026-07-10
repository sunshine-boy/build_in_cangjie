// JcaTlsRawKeyCertificate.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsRawKeyCertificate
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::KeyUsage
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::jce::interfaces::ECPublicKey
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::HashAlgorithm
use bouncycastle::tls::SignatureAlgorithm
use bouncycastle::tls::SignatureScheme
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::crypto::Tls13Verifier
use bouncycastle::tls::crypto::TlsCertificate
use bouncycastle::tls::crypto::TlsCertificateRole
use bouncycastle::tls::crypto::TlsEncryptor
use bouncycastle::tls::crypto::TlsVerifier
use bouncycastle::tls::crypto::impl::LegacyTls13Verifier
use bouncycastle::tls::crypto::impl::PQCUtil
use bouncycastle::tls::crypto::impl::RSAUtil
use javax::crypto::interfaces::DHPublicKey
use std::io
use std::math
use std::security

interface for {

    public func createEncryptor(tlsCertificateRole: Int64): TlsEncryptor {
    validateKeyUsageBit(KU_KEY_ENCIPHERMENT)
    match (tlsCertificateRole)        {
        case TlsCertificateRole.RSA_ENCRYPTION:
        {
            this.pubKeyRSA = getPubKeyRSA();
            return new JcaTlsRSAEncryptor(crypto, pubKeyRSA);
        }
        // TODO[gmssl]
//        case TlsCertificateRole.SM2_ENCRYPTION:
//        {
//            this.pubKeyEC = getPubKeyEC();
//            return new JcaTlsSM2Encryptor(crypto, pubKeyEC) {
    }
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func createVerifier(signatureAlgorithm: Int16): TlsVerifier {
    match (signatureAlgorithm)        {
        case SignatureAlgorithm.ed25519:
        case SignatureAlgorithm.ed448:
        {
            int signatureScheme = SignatureScheme.from(HashAlgorithm.Intrinsic, signatureAlgorithm);
            Tls13Verifier tls13Verifier = createVerifier(signatureScheme);
            return new LegacyTls13Verifier(signatureScheme, tls13Verifier) {
    }
    validateKeyUsageBit(KU_DIGITAL_SIGNATURE)
    match (signatureAlgorithm)        {
        case SignatureAlgorithm.dsa:
            return new JcaTlsDSAVerifier(crypto, getPubKeyDSS());

        case SignatureAlgorithm.ecdsa:
            return new JcaTlsECDSAVerifier(crypto, getPubKeyEC());

        case SignatureAlgorithm.rsa:
        {
            validateRSA_PKCS1();
            return new JcaTlsRSAVerifier(crypto, getPubKeyRSA());
        }

        case SignatureAlgorithm.rsa_pss_pss_sha256:
        case SignatureAlgorithm.rsa_pss_pss_sha384:
        case SignatureAlgorithm.rsa_pss_pss_sha512:
        {
            validateRSA_PSS_PSS(signatureAlgorithm);
            int signatureScheme = SignatureScheme.from(HashAlgorithm.Intrinsic, signatureAlgorithm);
            return new JcaTlsRSAPSSVerifier(crypto, getPubKeyRSA(), signatureScheme);
        }

        case SignatureAlgorithm.rsa_pss_rsae_sha256:
        case SignatureAlgorithm.rsa_pss_rsae_sha384:
        case SignatureAlgorithm.rsa_pss_rsae_sha512:
        {
            validateRSA_PSS_RSAE();
            int signatureScheme = SignatureScheme.from(HashAlgorithm.Intrinsic, signatureAlgorithm);
            return new JcaTlsRSAPSSVerifier(crypto, getPubKeyRSA(), signatureScheme);
        }

        // TODO[RFC 9189]
        case SignatureAlgorithm.gostr34102012_256:
        case SignatureAlgorithm.gostr34102012_512:

        default:
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

    public func getEncoded(): Array<Int8> {
    return keyInfo.getEncoded(ASN1Encoding.DER)
    }

    public func getExtension(extensionOID: ASN1ObjectIdentifier): Array<Int8> {
    return null
    }

    public func getSerialNumber(): BigInt {
    return null
    }

    public func getSigAlgOID(): String {
    return null
    }

    public func getSigAlgParams(): ASN1Encodable {
    return null
    }

    public func getLegacySignatureAlgorithm(): Int16 {
    let publicKey: PublicKey = getPublicKey()
    if (!supportsKeyUsageBit(KU_DIGITAL_SIGNATURE)) {
        return -1
    }
    // * RFC 5246 7.4.6. Client Certificate
    // * RSA public key; the certificate MUST allow the key to be used for signing with the
         * signature scheme and hash algorithm that will be employed in the certificate verify
         * message.
    // */        if (publicKey instanceof RSAPublicKey)        {
            return SignatureAlgorithm.rsa;
        }
    // * DSA public key; the certificate MUST allow the key to be used for signing with the hash
         * algorithm that will be employed in the certificate verify message.
    // if (publicKey instanceof DSAPublicKey)        {
            return SignatureAlgorithm.dsa;
        }
    // * ECDSA-capable public key; the certificate MUST allow the key to be used for signing with
         * the hash algorithm that will be employed in the certificate verify message; the public
         * key MUST use a curve and point format supported by the server.
    // if (publicKey instanceof ECPublicKey)        {
            // TODO Check the curve and point format
            return SignatureAlgorithm.ecdsa;
        }
    return -1
    }

    public func supportsSignatureAlgorithm(signatureAlgorithm: Int16): Bool {
    if (!supportsKeyUsageBit(KU_DIGITAL_SIGNATURE)) {
        return false
    }
    return implSupportsSignatureAlgorithm(signatureAlgorithm)
    }

    public func supportsSignatureAlgorithmCA(signatureAlgorithm: Int16): Bool {
    return implSupportsSignatureAlgorithm(signatureAlgorithm)
    }

    public func checkUsageInRole(tlsCertificateRole: Int64): TlsCertificate {
    match (tlsCertificateRole)        {
        case TlsCertificateRole.DH:
        {
            validateKeyUsageBit(KU_KEY_AGREEMENT);
            this.pubKeyDH = getPubKeyDH();
            return this;
        }

        case TlsCertificateRole.ECDH:
        {
            validateKeyUsageBit(KU_KEY_AGREEMENT);
            this.pubKeyEC = getPubKeyEC() {
    }
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func implSupportsSignatureAlgorithm(signatureAlgorithm: Int16): Bool {
    let publicKey: PublicKey = getPublicKey()
    match (signatureAlgorithm)        {
        case SignatureAlgorithm.rsa:
            return supportsRSA_PKCS1()
                && publicKey instanceof RSAPublicKey;

        case SignatureAlgorithm.dsa:
            return publicKey instanceof DSAPublicKey;

        case SignatureAlgorithm.ecdsa:
        case SignatureAlgorithm.ecdsa_brainpoolP256r1tls13_sha256:
        case SignatureAlgorithm.ecdsa_brainpoolP384r1tls13_sha384:
        case SignatureAlgorithm.ecdsa_brainpoolP512r1tls13_sha512:
            return publicKey instanceof ECPublicKey;

        case SignatureAlgorithm.ed25519:
            return "Ed25519".equals(publicKey.getAlgorithm());

        case SignatureAlgorithm.ed448:
            return "Ed448".equals(publicKey.getAlgorithm());

        case SignatureAlgorithm.rsa_pss_rsae_sha256:
        case SignatureAlgorithm.rsa_pss_rsae_sha384:
        case SignatureAlgorithm.rsa_pss_rsae_sha512:
            return supportsRSA_PSS_RSAE()
                && publicKey instanceof RSAPublicKey;

        case SignatureAlgorithm.rsa_pss_pss_sha256:
        case SignatureAlgorithm.rsa_pss_pss_sha384:
        case SignatureAlgorithm.rsa_pss_pss_sha512:
            return supportsRSA_PSS_PSS(signatureAlgorithm) {
        case SignatureAlgorithm.gostr34102012_256 =>
        case SignatureAlgorithm.gostr34102012_512 =>
    }
    }

    public func getPublicKey(): PublicKey {
    try        {
            KeyFactory keyFactory = crypto.getHelper().createKeyFactory(
                keyInfo.getAlgorithm().getAlgorithm().getId());
            return keyFactory.generatePublic(new X509EncodedKeySpec(keyInfo.getEncoded(ASN1Encoding.DER)));
        }
    catch (Exception e)        {
            throw new TlsFatalAlert(AlertDescription.unsupported_certificate, e);
        }
    }

    public func getSubjectPublicKeyInfo(): SubjectPublicKeyInfo {
    return keyInfo
    }

    public func supportsKeyUsageBit(keyUsageBit: Int64): Bool {
    return true
    }

    public func supportsMLDSA(mlDsaAlgOid: ASN1ObjectIdentifier): Bool {
    let pubKeyAlgID: AlgorithmIdentifier = getSubjectPublicKeyInfo().getAlgorithm()
    return PQCUtil.supportsMLDSA(pubKeyAlgID, mlDsaAlgOid)
    }

    public func supportsRSA_PKCS1(): Bool {
    let pubKeyAlgID: AlgorithmIdentifier = getSubjectPublicKeyInfo().getAlgorithm()
    return RSAUtil.supportsPKCS1(pubKeyAlgID)
    }

    public func supportsRSA_PSS_PSS(signatureAlgorithm: Int16): Bool {
    let pubKeyAlgID: AlgorithmIdentifier = getSubjectPublicKeyInfo().getAlgorithm()
    return RSAUtil.supportsPSS_PSS(signatureAlgorithm, pubKeyAlgID)
    }

    public func supportsRSA_PSS_RSAE(): Bool {
    let pubKeyAlgID: AlgorithmIdentifier = getSubjectPublicKeyInfo().getAlgorithm()
    return RSAUtil.supportsPSS_RSAE(pubKeyAlgID)
    }

    public func supportsSLHDSA(slhDsaAlgOid: ASN1ObjectIdentifier): Bool {
    let pubKeyAlgID: AlgorithmIdentifier = getSubjectPublicKeyInfo().getAlgorithm()
    return PQCUtil.supportsSLHDSA(pubKeyAlgID, slhDsaAlgOid)
    }

    public func validateKeyUsageBit(keyUsageBit: Int64) {
    if (!supportsKeyUsageBit(keyUsageBit))        {
            switch (keyUsageBit)
            {
            case KeyUsage.digitalSignature:
                throw new TlsFatalAlert(AlertDescription.certificate_unknown,
                    "KeyUsage does not allow digital signatures");
            case KeyUsage.keyAgreement:
                throw new TlsFatalAlert(AlertDescription.certificate_unknown,
                    "KeyUsage does not allow key agreement");
            case KeyUsage.keyEncipherment:
                throw new TlsFatalAlert(AlertDescription.certificate_unknown,
                    "KeyUsage does not allow key encipherment");
            default:
                throw new TlsFatalAlert(AlertDescription.internal_error) {
        ;
            }
    }
    }

    public func validateMLDSA(mlDsaAlgOid: ASN1ObjectIdentifier) {
    if (!supportsMLDSA(mlDsaAlgOid))        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "No support for ML-DSA signature scheme") {
    }
    }

    public func validateRSA_PKCS1() {
    if (!supportsRSA_PKCS1())        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "No support for rsa_pkcs1 signature schemes") {
    }
    }

    public func validateRSA_PSS_PSS(signatureAlgorithm: Int16) {
    if (!supportsRSA_PSS_PSS(signatureAlgorithm))        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown,
                "No support for rsa_pss_pss signature schemes") {
    }
    }

    public func validateRSA_PSS_RSAE() {
    if (!supportsRSA_PSS_RSAE())        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown,
                "No support for rsa_pss_rsae signature schemes") {
    }
    }

    public func validateSLHDSA(slhDsaAlgOid: ASN1ObjectIdentifier) {
    if (!supportsSLHDSA(slhDsaAlgOid))        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "No support for SLH-DSA signature scheme") {
    }
    }

}