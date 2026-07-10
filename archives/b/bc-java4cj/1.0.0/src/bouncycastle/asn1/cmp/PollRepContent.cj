// PollRepContent.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.PollRepContent
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class PollRepContent {

    static public func getInstance(o: Any): PollRepContent {
    if (o instanceof PollRepContent)        {
            return (PollRepContent) {
        o
    }
    if (o != null)        {
            return new PollRepContent(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func size(): Int64 {
    return certReqId.size
    }

    public func getCertReqId(index: Int64): ASN1Integer {
    return certReqId[index]
    }

    public func getCheckAfter(index: Int64): ASN1Integer {
    return checkAfter[index]
    }

    public func getReason(index: Int64): PKIFreeText {
    return reason[index]
    }

    public func toASN1Primitive(): ASN1Primitive {
    let outer: ASN1EncodableVector = ASN1EncodableVector(certReqId.size)
    var i = 0
    while (i != certReqId.size) {
        let v: ASN1EncodableVector = ASN1EncodableVector(3)
        v.append(certReqId[i])
        v.append(checkAfter[i])
        if (reason[i] != null)            {
                v.add(reason[i]) {
        }
        outer.append(new DERSequence(v))
        i++
    }
    return DERSequence(outer)
    }

}