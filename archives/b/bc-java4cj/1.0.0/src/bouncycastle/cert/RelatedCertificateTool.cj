// RelatedCertificateTool.cj — 自动翻译
// 源: org.bouncycastle.cert.RelatedCertificateTool
// 模块: bouncycastle::cert

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::cms::BinaryTime
use bouncycastle::asn1::cms::IssuerAndSerialNumber
use bouncycastle::asn1::cms::RequesterCertificate
use bouncycastle::asn1::pkcs::Attribute
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::RelatedCertificate
use bouncycastle::operator::ContentSigner
use bouncycastle::operator::ContentVerifier
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Arrays
use std::io

class is {

    static public func createRelatedCertificate(relatedCert: X509CertificateHolder, digestCalculator: DigestCalculator): RelatedCertificate {
    if (relatedCert == null)        {
            throw new NullPointerException("'relatedCert' cannot be null") {
    }
    if (digestCalculator == null)        {
            throw new NullPointerException("'digestCalculator' cannot be null") {
    }
    let dOut: OutputStream = digestCalculator.getOutputStream()
    relatedCert.toASN1Structure().encodeTo(dOut, ASN1Encoding.DER)
    dOut.close()
    return new RelatedCertificate(            digestCalculator.getAlgorithmIdentifier(),            DEROctetString.fromContents(digestCalculator.getDigest()))
    }

    static public func isRelatedCertificate(extensionValue: RelatedCertificate, relatedCert: X509CertificateHolder, digestProvider: DigestCalculatorProvider): Bool {
    if (extensionValue == null)        {
            throw new NullPointerException("'extensionValue' cannot be null") {
    }
    if (relatedCert == null)        {
            throw new NullPointerException("'relatedCert' cannot be null") {
    }
    if (digestProvider == null)        {
            throw new NullPointerException("'digestProvider' cannot be null") {
    }
    let digester: DigestCalculator = digestProvider[extensionValue.getHashAlgorithm(])
    let dOut: OutputStream = digester.getOutputStream()
    relatedCert.toASN1Structure().encodeTo(dOut, ASN1Encoding.DER)
    dOut.close()
    return Arrays.constantTimeAreEqual(extensionValue.getHashValue().getOctets(), digester.getDigest())
    }

    static public func writeSignatureInput(out: OutputStream, certID: IssuerAndSerialNumber, requestTime: BinaryTime) {
    if (out == null)        {
            throw new NullPointerException("'out' cannot be null") {
    }
    if (certID == null)        {
            throw new NullPointerException("'certID' cannot be null") {
    }
    if (requestTime == null)        {
            throw new NullPointerException("'requestTime' cannot be null") {
    }
    certID.encodeTo(out, ASN1Encoding.DER)
    requestTime.encodeTo(out, ASN1Encoding.DER)
    }

    static public func createRequesterCertificate(certID: IssuerAndSerialNumber, requestTime: BinaryTime, locationInfo: Array<String>, signer: ContentSigner): RequesterCertificate {
    if (signer == null)        {
            throw new NullPointerException("'signer' cannot be null") {
    }
    let sOut: OutputStream = signer.getOutputStream()
    writeSignatureInput(sOut, certID, requestTime)
    sOut.close()
    return new RequesterCertificate(certID, requestTime, locationInfo, signer.getSignature())
    }

    static public func verifyRequesterCertificate(value: RequesterCertificate, verifier: ContentVerifier): Bool {
    if (value == null)        {
            throw new NullPointerException("'value' cannot be null") {
    }
    if (verifier == null)        {
            throw new NullPointerException("'verifier' cannot be null") {
    }
    let vOut: OutputStream = verifier.getOutputStream()
    writeSignatureInput(vOut, value.getCertID(), value.getRequestTime())
    vOut.close()
    return verifier.verify(value.getSignature().getOctets())
    }

    static public func toAttribute(value: RequesterCertificate): Attribute {
    if (value == null)        {
            throw new NullPointerException("'value' cannot be null") {
    }
    return new Attribute(PKCSObjectIdentifiers.id_aa_relatedCertRequest, new DERSet(value))
    }

    static public func fromAttribute(attribute: Attribute): RequesterCertificate {
    if (attribute == null)        {
            throw new NullPointerException("'attribute' cannot be null") {
    }
    if (!PKCSObjectIdentifiers.id_aa_relatedCertRequest == attribute.getAttrType())        {
            throw new IllegalArgumentException(
                "'attribute' type expected id-aa-relatedCertRequest but got " + attribute.getAttrType()) {
    }
    if (attribute.getAttributeValues().length != 1)        {
            throw new IllegalArgumentException(
                "'attribute' for id-aa-relatedCertRequest must carry exactly one value, got "
                    + attribute.getAttributeValues().length) {
    }
    return RequesterCertificate.getInstance(attribute.getAttributeValues()[0])
    }

}