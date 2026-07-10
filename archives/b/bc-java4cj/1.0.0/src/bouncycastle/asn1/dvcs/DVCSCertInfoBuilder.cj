// DVCSCertInfoBuilder.cj — 自动翻译
// 源: org.bouncycastle.asn1.dvcs.DVCSCertInfoBuilder
// 模块: bouncycastle::asn1::dvcs

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::cmp::PKIStatusInfo
use bouncycastle::asn1::x509::DigestInfo
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::PolicyInformation

class DVCSCertInfoBuilder {

    public func build(): DVCSCertInfo {
    let v: ASN1EncodableVector = ASN1EncodableVector(10)
    if (version != DEFAULT_VERSION)        {
            v.add(version) {
    }
    v.append(dvReqInfo)
    v.append(messageImprint)
    v.append(serialNumber)
    v.append(responseTime)
    if (dvStatus != null)        {
            v.append(new DERTaggedObject(false, TAG_DV_STATUS, dvStatus)) {
    }
    if (policy != null)        {
            v.append(new DERTaggedObject(false, TAG_POLICY, policy)) {
    }
    if (reqSignature != null)        {
            v.append(new DERTaggedObject(false, TAG_REQ_SIGNATURE, reqSignature)) {
    }
    if (certs != null)        {
            v.append(new DERTaggedObject(false, TAG_CERTS, certs)) {
    }
    if (extensions != null)        {
            v.add(extensions) {
    }
    return DVCSCertInfo.getInstance(new DERSequence(v))
    }

    public func setVersion(version: Int64) {
    this.version = version
    }

    public func setDvReqInfo(dvReqInfo: DVCSRequestInformation) {
    this.dvReqInfo = dvReqInfo
    }

    public func setMessageImprint(messageImprint: DigestInfo) {
    this.messageImprint = messageImprint
    }

    public func setSerialNumber(serialNumber: ASN1Integer) {
    this.serialNumber = serialNumber
    }

    public func setResponseTime(responseTime: DVCSTime) {
    this.responseTime = responseTime
    }

    public func setDvStatus(dvStatus: PKIStatusInfo) {
    this.dvStatus = dvStatus
    }

    public func setPolicy(policy: PolicyInformation) {
    this.policy = policy
    }

    public func setReqSignature(reqSignature: ASN1Set) {
    this.reqSignature = reqSignature
    }

    public func setCerts(certs: Array<TargetEtcChain>) {
    this.certs = new DERSequence(certs)
    }

    public func setExtensions(extensions: Extensions) {
    this.extensions = extensions
    }

}