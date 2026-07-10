// BcTlsRawKeyCertificate.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsRawKeyCertificate
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::KeyUsage
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Signer
use bouncycastle::crypto::engines::RSAEngine
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::DHPublicKeyParameters
use bouncycastle::crypto::params::DSAPublicKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::Ed25519PublicKeyParameters
use bouncycastle::crypto::params::Ed448PublicKeyParameters
use bouncycastle::crypto::params::MLDSAPublicKeyParameters
use bouncycastle::crypto::params::ParametersWithID
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::params::SLHDSAPublicKeyParameters
use bouncycastle::crypto::signers::DSADigestSigner
use bouncycastle::crypto::signers::ECDSASigner
use bouncycastle::crypto::signers::Ed25519Signer
use bouncycastle::crypto::signers::Ed448Signer
use bouncycastle::crypto::signers::MLDSASigner
use bouncycastle::crypto::signers::PSSSigner
use bouncycastle::crypto::signers::RSADigestSigner
use bouncycastle::crypto::signers::SLHDSASigner
use bouncycastle::crypto::signers::SM2Signer
use bouncycastle::crypto::util::PublicKeyFactory
use bouncycastle::pqc::crypto::MessageSignerAdapter
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::HashAlgorithm
use bouncycastle::tls::SignatureAlgorithm
use bouncycastle::tls::SignatureScheme
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::Tls13Verifier
use bouncycastle::tls::crypto::TlsCertificate
use bouncycastle::tls::crypto::TlsCertificateRole
use bouncycastle::tls::crypto::TlsCryptoUtils
use bouncycastle::tls::crypto::TlsEncryptor
use bouncycastle::tls::crypto::TlsVerifier
use bouncycastle::tls::crypto::impl::LegacyTls13Verifier
use bouncycastle::tls::crypto::impl::PQCUtil
use bouncycastle::tls::crypto::impl::RSAUtil
use bouncycastle::util::Strings
use std::io
use std::math

class for {

    public func getSubjectPublicKeyInfo(): SubjectPublicKeyInfo {
    return keyInfo
    }

    public func createEncryptor(tlsCertificateRole: Int64): TlsEncryptor {
    validateKeyUsage(KeyUsage.keyEncipherment)
    match (tlsCertificateRole)        {
        case TlsCertificateRole.RSA_ENCRYPTION:
        {
            this.pubKeyRSA = getPubKeyRSA();
            return new BcTlsRSAEncryptor(crypto, pubKeyRSA);
        }
        // TODO[gmssl]
//        case TlsCertificateRole.SM2_ENCRYPTION:
//        {
//            this.pubKeyEC = getPubKeyEC();
//            return new BcTlsSM2Encryptor(crypto, pubKeyEC) {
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
    validateKeyUsage(KeyUsage.digitalSignature)
    match (signatureAlgorithm)        {
        case SignatureAlgorithm.dsa:
            return new BcTlsDSAVerifier(crypto, getPubKeyDSS());

        case SignatureAlgorithm.ecdsa:
            return new BcTlsECDSAVerifier(crypto, getPubKeyEC());

        case SignatureAlgorithm.rsa:
        {
            validateRSA_PKCS1();
            return new BcTlsRSAVerifier(crypto, getPubKeyRSA());
        }

        case SignatureAlgorithm.rsa_pss_pss_sha256:
        case SignatureAlgorithm.rsa_pss_pss_sha384:
        case SignatureAlgorithm.rsa_pss_pss_sha512:
        {
            validateRSA_PSS_PSS(signatureAlgorithm);
            int signatureScheme = SignatureScheme.from(HashAlgorithm.Intrinsic, signatureAlgorithm);
            return new BcTlsRSAPSSVerifier(crypto, getPubKeyRSA(), signatureScheme);
        }

        case SignatureAlgorithm.rsa_pss_rsae_sha256:
        case SignatureAlgorithm.rsa_pss_rsae_sha384:
        case SignatureAlgorithm.rsa_pss_rsae_sha512:
        {
            validateRSA_PSS_RSAE();
            int signatureScheme = SignatureScheme.from(HashAlgorithm.Intrinsic, signatureAlgorithm);
            return new BcTlsRSAPSSVerifier(crypto, getPubKeyRSA(), signatureScheme);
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
    let publicKey: AsymmetricKeyParameter = getPublicKey()
    if (publicKey.isPrivate())        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    if (!supportsKeyUsage(KeyUsage.digitalSignature)) {
        return -1
    }
    // * RFC 5246 7.4.6. Client Certificate
    // * RSA public key; the certificate MUST allow the key to be used for signing with the
         * signature scheme and hash algorithm that will be employed in the certificate verify
         * message.
    // */        if (publicKey instanceof RSAKeyParameters)        {
            return SignatureAlgorithm.rsa;
        }
    // * DSA public key; the certificate MUST allow the key to be used for signing with the
         * hash algorithm that will be employed in the certificate verify message.
    // if (publicKey instanceof DSAPublicKeyParameters)        {
            return SignatureAlgorithm.dsa;
        }
    // * ECDSA-capable public key; the certificate MUST allow the key to be used for signing
         * with the hash algorithm that will be employed in the certificate verify message; the
         * public key MUST use a curve and point format supported by the server.
    // if (publicKey instanceof ECPublicKeyParameters)        {
            // TODO Check the curve and point format
            return SignatureAlgorithm.ecdsa;
        }
    return -1
    }

    public func getPubKeyDH(): DHPublicKeyParameters {
    try        {
            return (DHPublicKeyParameters)getPublicKey();
        }
    catch (ClassCastException e)        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not DH", e);
        }
    }

    public func getPubKeyDSS(): DSAPublicKeyParameters {
    try        {
            return (DSAPublicKeyParameters)getPublicKey();
        }
    catch (ClassCastException e)        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not DSS", e);
        }
    }

    public func getPubKeyEC(): ECPublicKeyParameters {
    try        {
            return (ECPublicKeyParameters)getPublicKey();
        }
    catch (ClassCastException e)        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not EC", e);
        }
    }

    public func getPubKeyEd25519(): Ed25519PublicKeyParameters {
    try        {
            return (Ed25519PublicKeyParameters)getPublicKey();
        }
    catch (ClassCastException e)        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not Ed25519", e);
        }
    }

    public func getPubKeyEd448(): Ed448PublicKeyParameters {
    try        {
            return (Ed448PublicKeyParameters)getPublicKey();
        }
    catch (ClassCastException e)        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not Ed448", e);
        }
    }

    public func getPubKeyMLDSA(): MLDSAPublicKeyParameters {
    try        {
            return (MLDSAPublicKeyParameters)getPublicKey();
        }
    catch (ClassCastException e)        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not ML-DSA", e);
        }
    }

    public func getPubKeySLHDSA(): SLHDSAPublicKeyParameters {
    try        {
            return (SLHDSAPublicKeyParameters)getPublicKey();
        }
    catch (ClassCastException e)        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not SLH-DSA", e);
        }
    }

    public func getPubKeyRSA(): RSAKeyParameters {
    try        {
            return (RSAKeyParameters)getPublicKey();
        }
    catch (ClassCastException e)        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not RSA", e);
        }
    }

    public func supportsSignatureAlgorithm(signatureAlgorithm: Int16): Bool {
    return supportsSignatureAlgorithm(signatureAlgorithm, KeyUsage.digitalSignature)
    }

    public func supportsSignatureAlgorithmCA(signatureAlgorithm: Int16): Bool {
    return supportsSignatureAlgorithm(signatureAlgorithm, KeyUsage.keyCertSign)
    }

    public func checkUsageInRole(tlsCertificateRole: Int64): TlsCertificate {
    match (tlsCertificateRole)        {
        case TlsCertificateRole.DH:
        {
            validateKeyUsage(KeyUsage.keyAgreement);
            this.pubKeyDH = getPubKeyDH();
            return this;
        }

        case TlsCertificateRole.ECDH:
        {
            validateKeyUsage(KeyUsage.keyAgreement);
            this.pubKeyEC = getPubKeyEC() {
    }
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func getPublicKey(): AsymmetricKeyParameter {
    try        {
            return PublicKeyFactory.createKey(keyInfo);
        }
    catch (RuntimeException e)        {
            throw new TlsFatalAlert(AlertDescription.unsupported_certificate, e);
        }
    }

    public func supportsKeyUsage(keyUsageBit: Int64): Bool {
    return true
    }

    public func supportsMLDSA(mlDsaAlgOid: ASN1ObjectIdentifier): Bool {
    let pubKeyAlgID: AlgorithmIdentifier = keyInfo.getAlgorithm()
    return PQCUtil.supportsMLDSA(pubKeyAlgID, mlDsaAlgOid)
    }

    public func supportsRSA_PKCS1(): Bool {
    let pubKeyAlgID: AlgorithmIdentifier = keyInfo.getAlgorithm()
    return RSAUtil.supportsPKCS1(pubKeyAlgID)
    }

    public func supportsRSA_PSS_PSS(signatureAlgorithm: Int16): Bool {
    let pubKeyAlgID: AlgorithmIdentifier = keyInfo.getAlgorithm()
    return RSAUtil.supportsPSS_PSS(signatureAlgorithm, pubKeyAlgID)
    }

    public func supportsRSA_PSS_RSAE(): Bool {
    let pubKeyAlgID: AlgorithmIdentifier = keyInfo.getAlgorithm()
    return RSAUtil.supportsPSS_RSAE(pubKeyAlgID)
    }

    public func supportsSLHDSA(slhDsaAlgOid: ASN1ObjectIdentifier): Bool {
    let pubKeyAlgID: AlgorithmIdentifier = keyInfo.getAlgorithm()
    return PQCUtil.supportsSLHDSA(pubKeyAlgID, slhDsaAlgOid)
    }

    public func validateKeyUsage(keyUsageBit: Int64) {
    if (!supportsKeyUsage(keyUsageBit))        {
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