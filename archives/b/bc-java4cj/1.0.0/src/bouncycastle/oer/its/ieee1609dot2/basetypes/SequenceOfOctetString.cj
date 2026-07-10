// SequenceOfOctetString.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.SequenceOfOctetString
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use std::collection

class SequenceOfOctetString {

    static public func getInstance(o: Any): SequenceOfOctetString {
    if (o instanceof SequenceOfOctetString)        {
            return (SequenceOfOctetString) {
        o
    }
    else if (o != null)        {
            return new SequenceOfOctetString(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getOctetStrings(): ASN1OctetString {
    return octetStrings
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    var i = 0
    while (i != octetStrings.size) {
        v.append(octetStrings[i])
        i++
    }
    return DERSequence(v)
    }

}