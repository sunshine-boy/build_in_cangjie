// JcaX509ExtensionUtils.cj — 自动翻译
// 源: org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
// 模块: bouncycastle::cert::jcajce

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::AuthorityKeyIdentifier
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::SubjectKeyIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::cert::X509ExtensionUtils
use bouncycastle::operator::DigestCalculator
use std::io
use std::math
use std::security

class JcaX509ExtensionUtils {

    public func createAuthorityKeyIdentifier(cert: X509Certificate): AuthorityKeyIdentifier {
    return super.createAuthorityKeyIdentifier(new JcaX509CertificateHolder(cert))
    }

    public func createSubjectKeyIdentifier(publicKey: PublicKey): SubjectKeyIdentifier {
    return super.createSubjectKeyIdentifier(SubjectPublicKeyInfo.getInstance(publicKey.getEncoded()))
    }

    public func createTruncatedSubjectKeyIdentifier(publicKey: PublicKey): SubjectKeyIdentifier {
    return super.createTruncatedSubjectKeyIdentifier(SubjectPublicKeyInfo.getInstance(publicKey.getEncoded()))
    }

    static public func parseExtensionValue(encExtValue: Array<Int8>): ASN1Primitive {
    return ASN1Primitive.fromByteArray(ASN1OctetString.getInstance(encExtValue).getOctets())
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1)
    }

    public func getOutputStream(): OutputStream {
    return bOut
    }

    public func getDigest(): Array<Int8> {
    let bytes: Array<Int8> = digest.digest(bOut.toByteArray())
    bOut.reset()
    return bytes
    }

}