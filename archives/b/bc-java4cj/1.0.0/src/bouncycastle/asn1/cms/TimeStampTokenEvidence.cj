// TimeStampTokenEvidence.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.TimeStampTokenEvidence
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use std::collection

class TimeStampTokenEvidence {

    static public func getInstance(tagged: ASN1TaggedObject, explicit: Bool): TimeStampTokenEvidence {
    return getInstance(ASN1Sequence.getInstance(tagged, explicit))
    }

    public func toTimeStampAndCRLArray(): Array<TimeStampAndCRL> {
    return copy(timeStampAndCRLs)
    }

    public func copy(tsAndCrls: Array<TimeStampAndCRL>): Array<TimeStampAndCRL> {
    let tmp: Array<TimeStampAndCRL> = Array<TimeStampAndCRL>(tsAndCrls.size)
    Array::copyOf(tsAndCrls,  tmp.size)
    return tmp
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(timeStampAndCRLs.size)
    var i = 0
    while (i != timeStampAndCRLs.size) {
        v.append(timeStampAndCRLs[i])
        i++
    }
    return DERSequence(v)
    }

}