// PKIResponse.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.PKIResponse
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence

class PKIResponse {

    static public func getInstance(o: Any): PKIResponse {
    if (o instanceof PKIResponse)        {
            return (PKIResponse) {
        o
    }
    if (o != null)        {
            return new PKIResponse(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(controlSequence)
    v.append(cmsSequence)
    v.append(otherMsgSequence)
    return DERSequence(v)
    }

    public func getControlSequence(): ASN1Sequence {
    return controlSequence
    }

    public func getCmsSequence(): ASN1Sequence {
    return cmsSequence
    }

    public func getOtherMsgSequence(): ASN1Sequence {
    return otherMsgSequence
    }

}