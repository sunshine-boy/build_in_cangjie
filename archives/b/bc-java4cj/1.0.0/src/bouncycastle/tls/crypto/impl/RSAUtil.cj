// RSAUtil.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.RSAUtil
// 模块: bouncycastle::tls::crypto::impl

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Null
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RSASSAPSSparams
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::tls::SignatureAlgorithm
use bouncycastle::tls::crypto::CryptoHashAlgorithm
use bouncycastle::tls::crypto::TlsCryptoUtils
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::io

class RSAUtil {

    static public func supportsPKCS1(pubKeyAlgID: AlgorithmIdentifier): Bool {
    let oid: ASN1ObjectIdentifier = pubKeyAlgID.getAlgorithm()
    return PKCSObjectIdentifiers.rsaEncryption == oid            || X509ObjectIdentifiers.id_ea_rsa == oid
    }

    static public func supportsPSS_PSS(signatureAlgorithm: Int16, pubKeyAlgID: AlgorithmIdentifier): Bool {
    let oid: ASN1ObjectIdentifier = pubKeyAlgID.getAlgorithm()
    if (!PKCSObjectIdentifiers.id_RSASSA_PSS == oid) {
        return false
    }
    // * TODO ASN.1 NULL shouldn't really be allowed here; it's a workaround for e.g. Oracle JDK
         * 1.8.0_241, where the X.509 certificate implementation adds the NULL when re-encoding the
         * original parameters. It appears it was fixed at some later date (OpenJDK 12.0.2 does not
         * have the issue), but not sure exactly when.
    // ASN1Encodable pssParams = pubKeyAlgID.getParameters();
    if (null == pssParams || pssParams instanceof ASN1Null)        {
            switch (signatureAlgorithm) {
        case SignatureAlgorithm.rsa_pss_pss_sha256:
            case SignatureAlgorithm.rsa_pss_pss_sha384:
            case SignatureAlgorithm.rsa_pss_pss_sha512:
                return true;
            default:
                return false;
            }
    }
    var encoded: Array<Int8>
    try        {
            encoded = pssParams.toASN1Primitive().getEncoded(ASN1Encoding.DER);
        }
    catch (Exception e)        {
            return false;
        }
    byte[] expected_A, expected_B
    match (signatureAlgorithm) {
        case SignatureAlgorithm.rsa_pss_pss_sha256 =>
        expected_A = RSAPSSParams_256_A;
            expected_B = RSAPSSParams_256_B
        case SignatureAlgorithm.rsa_pss_pss_sha384 =>
        expected_A = RSAPSSParams_384_A;
            expected_B = RSAPSSParams_384_B
        case SignatureAlgorithm.rsa_pss_pss_sha512 =>
        expected_A = RSAPSSParams_512_A;
            expected_B = RSAPSSParams_512_B
    }
    return Arrays.areEqual(expected_A, encoded)            || Arrays.areEqual(expected_B, encoded)
    }

    static public func supportsPSS_RSAE(pubKeyAlgID: AlgorithmIdentifier): Bool {
    let oid: ASN1ObjectIdentifier = pubKeyAlgID.getAlgorithm()
    return PKCSObjectIdentifiers.rsaEncryption == oid
    }

}