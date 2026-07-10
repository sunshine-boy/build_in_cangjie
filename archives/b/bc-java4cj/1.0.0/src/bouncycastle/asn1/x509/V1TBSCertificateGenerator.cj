// V1TBSCertificateGenerator.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.V1TBSCertificateGenerator
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1UTCTime
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x500::X500Name

class V1TBSCertificateGenerator {

    public func setSerialNumber(serialNumber: ASN1Integer) {
    this.serialNumber = serialNumber
    }

    public func setSignature(signature: AlgorithmIdentifier) {
    this.signature = signature
    }

    public func setIssuer(issuer: X509Name) {
    setIssuer(X500Name.getInstance(issuer.toASN1Primitive()))
    }

    public func setValidity(validity: Validity) {
    this.validity = validity
    this.startDate = null
    this.endDate = null
    }

    public func setStartDate(startDate: Time) {
    this.validity = null
    this.startDate = startDate
    }

    public func setEndDate(endDate: Time) {
    this.validity = null
    this.endDate = endDate
    }

    public func setSubject(subject: X509Name) {
    this.subject = X500Name.getInstance(subject.toASN1Primitive())
    }

    public func setSubjectPublicKeyInfo(pubKeyInfo: SubjectPublicKeyInfo) {
    this.subjectPublicKeyInfo = pubKeyInfo
    }

    public func generateTBSCertificate(): TBSCertificate {
    if ((serialNumber == null) || (signature == null) || (issuer == null) ||            (validity == null && (startDate == null || endDate == null)) ||            (subject == null) || (subjectPublicKeyInfo == null))        {
            throw new IllegalStateException("not all mandatory fields set in V1 TBScertificate generator") {
    }
    if (issuer.size == 0)        {
            throw new IllegalStateException("issuer is an empty distinguished name") {
    }
    return (if(new TBSCertificate(ASN1Integer.ZERO, serialNumber, signature, issuer,            validity != null) { validity } else { new Validity(startDate, endDate), subject, subjectPublicKeyInfo, null,            null, null) })
    }

}