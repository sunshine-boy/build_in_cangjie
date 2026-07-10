// OriginatorInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.OriginatorInfo
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject

class OriginatorInfo {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): OriginatorInfo {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getCertificates(): ASN1Set {
    return certs
    }

    public func getCRLs(): ASN1Set {
    return crls
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    if (certs != null)        {
            v.append(new DERTaggedObject(false, 0, certs)) {
    }
    if (crls != null)        {
            v.append(new DERTaggedObject(false, 1, crls)) {
    }
    return DERSequence(v)
    }

}