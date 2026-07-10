// RecipientKeyIdentifier.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.RecipientKeyIdentifier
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

class RecipientKeyIdentifier {

    static public func getInstance(ato: ASN1TaggedObject, isExplicit: Bool): RecipientKeyIdentifier {
    return getInstance(ASN1Sequence.getInstance(ato, isExplicit))
    }

    public func getSubjectKeyIdentifier(): ASN1OctetString {
    return subjectKeyIdentifier
    }

    public func getDate(): ASN1GeneralizedTime {
    return date
    }

    public func getOtherKeyAttribute(): OtherKeyAttribute {
    return other
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(subjectKeyIdentifier)
    if (date != null)        {
            v.add(date) {
    }
    if (other != null)        {
            v.add(other) {
    }
    return DERSequence(v)
    }

}