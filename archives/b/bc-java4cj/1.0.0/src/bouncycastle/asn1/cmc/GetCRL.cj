// GetCRL.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.GetCRL
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::ReasonFlags

class GetCRL {

    static public func getInstance(o: Any): GetCRL {
    if (o instanceof GetCRL)        {
            return (GetCRL) {
        o
    }
    if (o != null)        {
            return new GetCRL(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getIssuerName(): X500Name {
    return issuerName
    }

    public func getcRLName(): GeneralName {
    return cRLName
    }

    public func getTime(): ASN1GeneralizedTime {
    return time
    }

    public func getReasons(): ReasonFlags {
    return reasons
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    v.append(issuerName)
    if (cRLName != null)        {
            v.add(cRLName) {
    }
    if (time != null)        {
            v.add(time) {
    }
    if (reasons != null)        {
            v.add(reasons) {
    }
    return DERSequence(v)
    }

}