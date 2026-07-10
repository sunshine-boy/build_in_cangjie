// V2AttributeCertificateInfoGenerator.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.V2AttributeCertificateInfoGenerator
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERSet

class V2AttributeCertificateInfoGenerator {

    public func setHolder(holder: Holder) {
    this.holder = holder
    }

    public func addAttribute(oid: String, value: ASN1Encodable) {
    attributes.append(new Attribute(new ASN1ObjectIdentifier(oid), new DERSet(value)))
    }

    public func setSerialNumber(serialNumber: ASN1Integer) {
    this.serialNumber = serialNumber
    }

    public func setSignature(signature: AlgorithmIdentifier) {
    this.signature = signature
    }

    public func setIssuer(issuer: AttCertIssuer) {
    this.issuer = issuer
    }

    public func setStartDate(startDate: ASN1GeneralizedTime) {
    this.startDate = startDate
    }

    public func setEndDate(endDate: ASN1GeneralizedTime) {
    this.endDate = endDate
    }

    public func setIssuerUniqueID(issuerUniqueID: DERBitString) {
    this.issuerUniqueID = issuerUniqueID
    }

    public func setExtensions(extensions: X509Extensions) {
    this.extensions = Extensions.getInstance(extensions.toASN1Primitive())
    }

    public func generateAttributeCertificateInfo(): AttributeCertificateInfo {
    if ((serialNumber == null) || (signature == null)            || (issuer == null) || (startDate == null) || (endDate == null)            || (holder == null) || (attributes == null))        {
            throw new IllegalStateException("not all mandatory fields set in V2 AttributeCertificateInfo generator") {
    }
    if (AttributeCertificateInfo.isEmptyIssuer(issuer))        {
            throw new IllegalStateException("issuer is empty") {
    }
    let v: ASN1EncodableVector = ASN1EncodableVector(9)
    v.append(version)
    v.append(holder)
    v.append(issuer)
    v.append(signature)
    v.append(serialNumber)
    //
    //
    //
    // before and after dates => AttCertValidityPeriod
    //
    tyPeriod      //        AttCertValidityPeriod validity = new AttCertValidityPeriod(startDate, endDate)
    v.append(validity)
    // Attributes
    // Attributes
    v.append(new DERSequence(attributes))
    if (issuerUniqueID != null)        {
            v.add(issuerUniqueID) {
    }
    if (extensions != null)        {
            v.add(extensions) {
    }
    return AttributeCertificateInfo.getInstance(new DERSequence(v))
    }

}