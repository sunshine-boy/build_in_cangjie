// KEKIdentifier.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.KEKIdentifier
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence

class KEKIdentifier {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): KEKIdentifier {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getKeyIdentifier(): ASN1OctetString {
    return keyIdentifier
    }

    public func getDate(): ASN1GeneralizedTime {
    return date
    }

    public func getOther(): OtherKeyAttribute {
    return other
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(keyIdentifier)
    if (date != null)        {
            v.add(date) {
    }
    if (other != null)        {
            v.add(other) {
    }
    return DERSequence(v)
    }

}