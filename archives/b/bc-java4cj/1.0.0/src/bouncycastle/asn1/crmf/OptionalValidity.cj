// OptionalValidity.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.OptionalValidity
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::Time
use std::collection

class OptionalValidity {

    static public func getInstance(o: Any): OptionalValidity {
    if (o instanceof OptionalValidity)        {
            return (OptionalValidity) {
        o
    }
    if (o != null)        {
            return new OptionalValidity(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): OptionalValidity {
    return new OptionalValidity(ASN1Sequence.getTagged(taggedObject, declaredExplicit))
    }

    public func getNotBefore(): Time {
    return notBefore
    }

    public func getNotAfter(): Time {
    return notAfter
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    if (notBefore != null)        {
            v.append(new DERTaggedObject(true, 0, notBefore)) {
        ; // CHOICE
    }
    if (notAfter != null)        {
            v.append(new DERTaggedObject(true, 1, notAfter)) {
        ; // CHOICE
    }
    return DERSequence(v)
    }

}