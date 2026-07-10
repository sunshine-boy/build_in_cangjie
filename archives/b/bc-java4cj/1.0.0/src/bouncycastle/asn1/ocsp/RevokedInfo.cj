// RevokedInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.ocsp.RevokedInfo
// 模块: bouncycastle::asn1::ocsp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Enumerated
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::CRLReason

class RevokedInfo {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): RevokedInfo {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getRevocationTime(): ASN1GeneralizedTime {
    return revocationTime
    }

    public func getRevocationReason(): CRLReason {
    return revocationReason
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(revocationTime)
    if (revocationReason != null)        {
            v.append(new DERTaggedObject(true, 0, revocationReason)) {
    }
    return DERSequence(v)
    }

}