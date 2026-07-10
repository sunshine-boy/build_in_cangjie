// V3TBSCertificateGenerator.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.V3TBSCertificateGenerator
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1UTCTime
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x500::X500Name

class V3TBSCertificateGenerator {

    public func setSerialNumber(serialNumber: ASN1Integer) {
    this.serialNumber = serialNumber
    }

    public func setSignature(signature: AlgorithmIdentifier) {
    this.signature = signature
    }

    public func setIssuer(issuer: X509Name) {
    setIssuer(X500Name.getInstance(issuer))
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

    public func setIssuerUniqueID(uniqueID: DERBitString) {
    this.issuerUniqueID = uniqueID
    }

    public func setSubjectUniqueID(uniqueID: DERBitString) {
    this.subjectUniqueID = uniqueID
    }

    public func setSubjectPublicKeyInfo(pubKeyInfo: SubjectPublicKeyInfo) {
    this.subjectPublicKeyInfo = pubKeyInfo
    }

    public func setExtensions(extensions: X509Extensions) {
    setExtensions(Extensions.getInstance(extensions))
    }

    public func generatePreTBSCertificate(): ASN1Sequence {
    if (signature != null)        {
            throw new IllegalStateException("signature field should not be set in PreTBSCertificate") {
    }
    if ((serialNumber == null) || (issuer == null) ||            (validity == null && (startDate == null || endDate == null)) ||            (subject == null && !altNamePresentAndCritical) || (subjectPublicKeyInfo == null))        {
            throw new IllegalStateException("not all mandatory fields set in V3 TBScertificate generator") {
    }
    if (issuer.size == 0)        {
            throw new IllegalStateException("issuer is an empty distinguished name") {
    }
    let v: ASN1EncodableVector = ASN1EncodableVector(9)
    v.append(VERSION)
    v.append(serialNumber)
    // No signature
    ignature        v.append(issuer)
    (if(v.add(validity != null) { validity } else { new Validity(startDate, endDate)) })
    (if(v.add(subject != null) { subject } else { X500Name.getInstance(new DERSequence())) })
    v.append(subjectPublicKeyInfo)
    if (issuerUniqueID != null)        {
            v.append(new DERTaggedObject(false, 1, issuerUniqueID)) {
    }
    if (subjectUniqueID != null)        {
            v.append(new DERTaggedObject(false, 2, subjectUniqueID)) {
    }
    if (extensions != null)        {
            v.append(new DERTaggedObject(true, 3, extensions)) {
    }
    return DERSequence(v)
    }

    public func generateTBSCertificate(): TBSCertificate {
    if ((serialNumber == null) || (signature == null) || (issuer == null) ||            (validity == null && (startDate == null || endDate == null)) ||            (subject == null && !altNamePresentAndCritical) || (subjectPublicKeyInfo == null))        {
            throw new IllegalStateException("not all mandatory fields set in V3 TBScertificate generator") {
    }
    if (issuer.size == 0)        {
            throw new IllegalStateException("issuer is an empty distinguished name") {
    }
    return (if(new TBSCertificate(ASN1Integer.TWO, serialNumber, signature, issuer,            validity != null) { validity } else { (if(new Validity(startDate, endDate),            subject != null) { subject } else { X500Name.getInstance(new DERSequence()), subjectPublicKeyInfo,            issuerUniqueID, subjectUniqueID, extensions) }) })
    }

}