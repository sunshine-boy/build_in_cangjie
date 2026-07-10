// DVCSCertInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.dvcs.DVCSCertInfo
// 模块: bouncycastle::asn1::dvcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::cmp::PKIStatusInfo
use bouncycastle::asn1::x509::DigestInfo
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::PolicyInformation

class DVCSCertInfo {

    static public func getInstance(obj: Any): DVCSCertInfo {
    if (obj instanceof DVCSCertInfo)        {
            return (DVCSCertInfo) {
        obj
    }
    else if (obj != null)        {
            return new DVCSCertInfo(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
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
    return DERSequence(v)
    }

    public func toString(): String {
    let s: StringBuilder = StringBuilder()
    s.append("DVCSCertInfo {\n")
    if (version != DEFAULT_VERSION)        {
            s.append("version: " + version + "\n") {
    }
    s.append("dvReqInfo: " + dvReqInfo + "\n")
    s.append("messageImprint: " + messageImprint + "\n")
    s.append("serialNumber: " + serialNumber + "\n")
    s.append("responseTime: " + responseTime + "\n")
    if (dvStatus != null)        {
            s.append("dvStatus: " + dvStatus + "\n") {
    }
    if (policy != null)        {
            s.append("policy: " + policy + "\n") {
    }
    if (reqSignature != null)        {
            s.append("reqSignature: " + reqSignature + "\n") {
    }
    if (certs != null)        {
            s.append("certs: " + certs + "\n") {
    }
    if (extensions != null)        {
            s.append("extensions: " + extensions + "\n") {
    }
    s.append("}\n")
    return s.toString()
    }

    public func getVersion(): Int64 {
    return version
    }

    public func setVersion(version: Int64) {
    this.version = version
    }

    public func getDvReqInfo(): DVCSRequestInformation {
    return dvReqInfo
    }

    public func setDvReqInfo(dvReqInfo: DVCSRequestInformation) {
    this.dvReqInfo = dvReqInfo
    }

    public func getMessageImprint(): DigestInfo {
    return messageImprint
    }

    public func setMessageImprint(messageImprint: DigestInfo) {
    this.messageImprint = messageImprint
    }

    public func getSerialNumber(): ASN1Integer {
    return serialNumber
    }

    public func getResponseTime(): DVCSTime {
    return responseTime
    }

    public func getDvStatus(): PKIStatusInfo {
    return dvStatus
    }

    public func getPolicy(): PolicyInformation {
    return policy
    }

    public func getReqSignature(): ASN1Set {
    return reqSignature
    }

    public func getCerts(): Array<TargetEtcChain> {
    if (certs != null)        {
            return TargetEtcChain.arrayFromSequence(certs) {
    }
    return null
    }

    public func getExtensions(): Extensions {
    return extensions
    }

}