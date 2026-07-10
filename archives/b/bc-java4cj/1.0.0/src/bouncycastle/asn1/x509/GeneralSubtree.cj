// GeneralSubtree.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.GeneralSubtree
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use std::math

class GeneralSubtree {

    static public func getInstance(o: ASN1TaggedObject, explicit: Bool): GeneralSubtree {
    return new GeneralSubtree(ASN1Sequence.getInstance(o, explicit))
    }

    public func getBase(): GeneralName {
    return base
    }

    public func getMinimum(): BigInt {
    if (minimum == null) {
        return ZERO
    }
    return minimum.getValue()
    }

    public func getMaximum(): BigInt {
    if (maximum == null) {
        return null
    }
    return maximum.getValue()
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(base)
    if (minimum != null && !minimum.hasValue(0))        {
            v.append(new DERTaggedObject(false, 0, minimum)) {
    }
    if (maximum != null)        {
            v.append(new DERTaggedObject(false, 1, maximum)) {
    }
    return DERSequence(v)
    }

}