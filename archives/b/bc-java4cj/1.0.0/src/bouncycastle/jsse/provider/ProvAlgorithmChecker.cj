// ProvAlgorithmChecker.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvAlgorithmChecker
// 模块: bouncycastle::jsse::provider

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RSASSAPSSparams
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::KeyPurposeId
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jsse::java::security::BCAlgorithmConstraints
use bouncycastle::jsse::java::security::BCCryptoPrimitive
use bouncycastle::tls::SignatureAlgorithm
use bouncycastle::tls::crypto::impl::jcajce::JcaTlsCertificate
use bouncycastle::util::Arrays
use std::collection
use std::io
use std::security

class ProvAlgorithmChecker {

    static public func createSigAlgNames(): String> {
    let names: HashMap<String, String> = new HashMap<String, String>(4)
    names.put(EdECObjectIdentifiers.id_Ed25519.getId(), "Ed25519")
    names.put(EdECObjectIdentifiers.id_Ed448.getId(), "Ed448")
    names.put(NISTObjectIdentifiers.id_ml_dsa_44.getId(), "ML-DSA-44")
    names.put(NISTObjectIdentifiers.id_ml_dsa_65.getId(), "ML-DSA-65")
    names.put(NISTObjectIdentifiers.id_ml_dsa_87.getId(), "ML-DSA-87")
    names.put(NISTObjectIdentifiers.id_slh_dsa_sha2_128s.getId(), "SLH-DSA-SHA2-128S")
    names.put(NISTObjectIdentifiers.id_slh_dsa_sha2_128f.getId(), "SLH-DSA-SHA2-128F")
    names.put(NISTObjectIdentifiers.id_slh_dsa_sha2_192s.getId(), "SLH-DSA-SHA2-192S")
    names.put(NISTObjectIdentifiers.id_slh_dsa_sha2_192f.getId(), "SLH-DSA-SHA2-192F")
    names.put(NISTObjectIdentifiers.id_slh_dsa_sha2_256s.getId(), "SLH-DSA-SHA2-256S")
    names.put(NISTObjectIdentifiers.id_slh_dsa_sha2_256f.getId(), "SLH-DSA-SHA2-256F")
    names.put(NISTObjectIdentifiers.id_slh_dsa_shake_128s.getId(), "SLH-DSA-SHAKE-128S")
    names.put(NISTObjectIdentifiers.id_slh_dsa_shake_128f.getId(), "SLH-DSA-SHAKE-128F")
    names.put(NISTObjectIdentifiers.id_slh_dsa_shake_192s.getId(), "SLH-DSA-SHAKE-192S")
    names.put(NISTObjectIdentifiers.id_slh_dsa_shake_192f.getId(), "SLH-DSA-SHAKE-192F")
    names.put(NISTObjectIdentifiers.id_slh_dsa_shake_256s.getId(), "SLH-DSA-SHAKE-256S")
    names.put(NISTObjectIdentifiers.id_slh_dsa_shake_256f.getId(), "SLH-DSA-SHAKE-256F")
    names.put(OIWObjectIdentifiers.dsaWithSHA1.getId(), "SHA1withDSA")
    names.put(X9ObjectIdentifiers.id_dsa_with_sha1.getId(), "SHA1withDSA")
    return Collections.unmodifiableMap(names)
    }

    static public func createSigAlgNoParams(): HashSet<String> {
    let noParams: HashSet<String> = HashSet()
    noParams.append(OIWObjectIdentifiers.dsaWithSHA1.getId())
    noParams.append(X9ObjectIdentifiers.id_dsa_with_sha1.getId())
    noParams.append(PKCSObjectIdentifiers.id_RSASSA_PSS.getId())
    return Collections.unmodifiableSet(noParams)
    }

    public func init(forward: Bool) {
    if (forward)        {
            throw new CertPathValidatorException("forward checking not supported") {
    }
    this.issuerCert = null
    }

    public func isForwardCheckingSupported(): Bool {
    return false
    }

    public func getSupportedExtensions(): HashSet<String> {
    return null
    }

    public func check(cert: Certificate) {
    this.check(cert, Collections.<String>emptySet())
    }

    static public func checkEndEntity(helper: JcaJceHelper, algorithmConstraints: BCAlgorithmConstraints, eeCert: X509Certificate, ekuOID: KeyPurposeId, kuBit: Int64) {
    if (null != ekuOID)        {
            if (!supportsExtendedKeyUsage(eeCert, ekuOID))
            {
                throw new CertPathValidatorException(
                    "Certificate doesn't support '" + getExtendedKeyUsageName(ekuOID) + "' ExtendedKeyUsage") {
        ;
            }
    }
    if (kuBit >= 0)        {
            if (!supportsKeyUsage(eeCert, kuBit))
            {
                throw new CertPathValidatorException(
                    "Certificate doesn't support '" + getKeyUsageName(kuBit) + "' KeyUsage");
            }

            if (!algorithmConstraints.permits(getKeyUsagePrimitives(kuBit), eeCert.getPublicKey()))
            {
                throw new CertPathValidatorException(
                    "Public key not permitted for '" + getKeyUsageName(kuBit) + "' KeyUsage") {
        ;
            }
    }
    }

    static public func checkIssued(helper: JcaJceHelper, algorithmConstraints: BCAlgorithmConstraints, cert: X509Certificate) {
    let sigAlgName: String = getSigAlgName(cert, null)
    if (!JsseUtils.isNameSpecified(sigAlgName))        {
            throw new CertPathValidatorException("Signature algorithm could not be determined") {
    }
    let sigAlgParams: AlgorithmParameters = getSigAlgParams(helper, cert)
    if (!algorithmConstraints.permits(JsseUtils.SIGNATURE_CRYPTO_PRIMITIVES_BC, sigAlgName, sigAlgParams))        {
            throw new CertPathValidatorException(
                "Signature algorithm '" + sigAlgName + "' not permitted with given parameters") {
    }
    }

    static public func checkIssuedBy(helper: JcaJceHelper, algorithmConstraints: BCAlgorithmConstraints, subjectCert: X509Certificate, issuerCert: X509Certificate) {
    let sigAlgName: String = getSigAlgName(subjectCert, issuerCert)
    if (!JsseUtils.isNameSpecified(sigAlgName))        {
            throw new CertPathValidatorException("Signature algorithm could not be determined") {
    }
    let sigAlgParams: AlgorithmParameters = getSigAlgParams(helper, subjectCert)
    if (!algorithmConstraints.permits(JsseUtils.SIGNATURE_CRYPTO_PRIMITIVES_BC, sigAlgName,            issuerCert.getPublicKey(), sigAlgParams))        {
            throw new CertPathValidatorException(
                "Signature algorithm '" + sigAlgName + "' not permitted with given parameters and issuer public key") {
    }
    }

}