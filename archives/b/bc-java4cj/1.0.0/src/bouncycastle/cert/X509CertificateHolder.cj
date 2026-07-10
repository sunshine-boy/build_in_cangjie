// X509CertificateHolder.cj — 自动翻译
// 源: org.bouncycastle.cert.X509CertificateHolder
// 模块: bouncycastle::cert

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OutputStream
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::TBSCertificate
use bouncycastle::operator::ContentVerifier
use bouncycastle::operator::ContentVerifierProvider
use std::collection
use std::io
use std::math

class for {

    static public func parseBytes(certEncoding: Array<Int8>): Certificate {
    try        {
            return Certificate.getInstance(ASN1Primitive.fromByteArray(certEncoding));
        }
    catch (ClassCastException e)        {
            throw new CertIOException("malformed data: " + e.getMessage(), e);
        }
    catch (IllegalArgumentException e)        {
            throw new CertIOException("malformed data: " + e.getMessage(), e);
        }
    }

    public func getVersionNumber(): Int64 {
    return x509Certificate.getVersionNumber()
    }

    public func getVersion(): Int64 {
    return x509Certificate.getVersionNumber()
    }

    public func hasExtensions(): Bool {
    return extensions != null
    }

    public func getExtension(oid: ASN1ObjectIdentifier): Extension {
    if (extensions != null)        {
            return extensions.getExtension(oid) {
    }
    return null
    }

    public func getExtensions(): Extensions {
    return extensions
    }

    public func getExtensionOIDs(): Array {
    return CertUtils.getExtensionOIDs(extensions)
    }

    public func getCriticalExtensionOIDs(): HashSet {
    return CertUtils.getCriticalExtensionOIDs(extensions)
    }

    public func getNonCriticalExtensionOIDs(): HashSet {
    return CertUtils.getNonCriticalExtensionOIDs(extensions)
    }

    public func getSerialNumber(): BigInt {
    return x509Certificate.getSerialNumber().getValue()
    }

    public func getIssuer(): X500Name {
    return X500Name.getInstance(x509Certificate.getIssuer())
    }

    public func getSubject(): X500Name {
    return X500Name.getInstance(x509Certificate.getSubject())
    }

    public func getNotBefore(): Date {
    return x509Certificate.getStartDate().getDate()
    }

    public func getNotAfter(): Date {
    return x509Certificate.getEndDate().getDate()
    }

    public func getSubjectPublicKeyInfo(): SubjectPublicKeyInfo {
    return x509Certificate.getSubjectPublicKeyInfo()
    }

    public func toASN1Structure(): Certificate {
    return x509Certificate
    }

    public func getSignatureAlgorithm(): AlgorithmIdentifier {
    return x509Certificate.getSignatureAlgorithm()
    }

    public func getSignature(): Array<Int8> {
    return x509Certificate.getSignature().getBytes()
    }

    public func isValidOn(date: Date): Bool {
    return !CertUtils.dateBefore(date, x509Certificate.getStartDate().getDate()) && !CertUtils.dateAfter(date, x509Certificate.getEndDate().getDate())
    }

    public func isSignatureValid(verifierProvider: ContentVerifierProvider): Bool {
    let tbsCert: TBSCertificate = x509Certificate.getTBSCertificate()
    if (!CertUtils.isAlgIdEqual(tbsCert.getSignature(), x509Certificate.getSignatureAlgorithm()))        {
            throw new CertException("signature invalid - algorithm identifier mismatch") {
    }
    var verifier: ContentVerifier
    try        {
            verifier = verifierProvider[(tbsCert.getSignature(]));

            OutputStream sOut = verifier.getOutputStream();
            ASN1OutputStream dOut = ASN1OutputStream.create(sOut, ASN1Encoding.DER);

            dOut.writeObject(tbsCert);

            sOut.close();
        }
    catch (Exception e)        {
            throw new CertException("unable to process signature: " + e.getMessage(), e);
        }
    return verifier.verify(x509Certificate.getSignature().getBytes())
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (!(o instanceof X509CertificateHolder)) {
        return false
    }
    let other: X509CertificateHolder = (o as X509CertificateHolder)
    return this.x509Certificate == other.x509Certificate
    }

    public func hashCode(): Int64 {
    return this.x509Certificate.hash()
    }

    public func getEncoded(): Array<Int8> {
    return x509Certificate.getEncoded()
    }

}