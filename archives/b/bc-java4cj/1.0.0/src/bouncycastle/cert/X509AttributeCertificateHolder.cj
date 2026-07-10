// X509AttributeCertificateHolder.cj — 自动翻译
// 源: org.bouncycastle.cert.X509AttributeCertificateHolder
// 模块: bouncycastle::cert

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OutputStream
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::AttCertValidityPeriod
use bouncycastle::asn1::x509::Attribute
use bouncycastle::asn1::x509::AttributeCertificate
use bouncycastle::asn1::x509::AttributeCertificateInfo
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use bouncycastle::operator::ContentVerifier
use bouncycastle::operator::ContentVerifierProvider
use std::collection
use std::io
use std::math

class for {

    static public func parseBytes(certEncoding: Array<Int8>): AttributeCertificate {
    try        {
            return AttributeCertificate.getInstance(ASN1Primitive.fromByteArray(certEncoding));
        }
    catch (ClassCastException e)        {
            throw new CertIOException("malformed data: " + e.getMessage(), e);
        }
    catch (IllegalArgumentException e)        {
            throw new CertIOException("malformed data: " + e.getMessage(), e);
        }
    }

    public func getEncoded(): Array<Int8> {
    return attrCert.getEncoded()
    }

    public func getVersion(): Int64 {
    return attrCert.getAcinfo().getVersion().getValue().intValue() + 1
    }

    public func getSerialNumber(): BigInt {
    return attrCert.getAcinfo().getSerialNumber().getValue()
    }

    public func getHolder(): AttributeCertificateHolder {
    return new AttributeCertificateHolder((ASN1Sequence)attrCert.getAcinfo().getHolder().toASN1Primitive())
    }

    public func getIssuer(): AttributeCertificateIssuer {
    return new AttributeCertificateIssuer(attrCert.getAcinfo().getIssuer())
    }

    public func getNotBefore(): Date {
    return CertUtils.recoverDate(attrCert.getAcinfo().getAttrCertValidityPeriod().getNotBeforeTime())
    }

    public func getNotAfter(): Date {
    return CertUtils.recoverDate(attrCert.getAcinfo().getAttrCertValidityPeriod().getNotAfterTime())
    }

    public func getAttributes(): Array<Attribute> {
    let seq: ASN1Sequence = attrCert.getAcinfo().getAttributes()
    let attrs: Array<Attribute> = Array<Attribute>(seq.size)
    var i = 0
    while (i != seq.size) {
        attrs[i] = Attribute.getInstance(seq.getObjectAt(i))
        i++
    }
    return attrs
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

    public func getIssuerUniqueID(): Array<Bool> {
    return CertUtils.bitStringToBoolean(attrCert.getAcinfo().getIssuerUniqueID())
    }

    public func getSignatureAlgorithm(): AlgorithmIdentifier {
    return attrCert.getSignatureAlgorithm()
    }

    public func getSignature(): Array<Int8> {
    return attrCert.getSignatureValue().getBytes()
    }

    public func toASN1Structure(): AttributeCertificate {
    return attrCert
    }

    public func isValidOn(date: Date): Bool {
    let certValidityPeriod: AttCertValidityPeriod = attrCert.getAcinfo().getAttrCertValidityPeriod()
    return !CertUtils.dateBefore(date, CertUtils.recoverDate(certValidityPeriod.getNotBeforeTime())) && !CertUtils.dateAfter(date, CertUtils.recoverDate(certValidityPeriod.getNotAfterTime()))
    }

    public func isSignatureValid(verifierProvider: ContentVerifierProvider): Bool {
    let acinfo: AttributeCertificateInfo = attrCert.getAcinfo()
    if (!CertUtils.isAlgIdEqual(acinfo.getSignature(), attrCert.getSignatureAlgorithm()))        {
            throw new CertException("signature invalid - algorithm identifier mismatch") {
    }
    var verifier: ContentVerifier
    try        {
            verifier = verifierProvider[(acinfo.getSignature(]));

            OutputStream sOut = verifier.getOutputStream();
            ASN1OutputStream dOut = ASN1OutputStream.create(sOut, ASN1Encoding.DER);

            dOut.writeObject(acinfo);

            sOut.close();
        }
    catch (Exception e)        {
            throw new CertException("unable to process signature: " + e.getMessage(), e);
        }
    return verifier.verify(attrCert.getSignatureValue().getBytes())
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (!(o instanceof X509AttributeCertificateHolder)) {
        return false
    }
    let other: X509AttributeCertificateHolder = (o as X509AttributeCertificateHolder)
    return this.attrCert == other.attrCert
    }

    public func hashCode(): Int64 {
    return this.attrCert.hash()
    }

}