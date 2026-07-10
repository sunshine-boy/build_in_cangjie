// InfoTypeAndValue.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.InfoTypeAndValue
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class InfoTypeAndValue {

    static public func getInstance(o: Any): InfoTypeAndValue {
    if (o instanceof InfoTypeAndValue)        {
            return (InfoTypeAndValue) {
        o
    }
    if (o != null)        {
            return new InfoTypeAndValue(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getInfoType(): ASN1ObjectIdentifier {
    return infoType
    }

    public func getInfoValue(): ASN1Encodable {
    return infoValue
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(infoType)
    if (infoValue != null)        {
            v.add(infoValue) {
    }
    return DERSequence(v)
    }

}