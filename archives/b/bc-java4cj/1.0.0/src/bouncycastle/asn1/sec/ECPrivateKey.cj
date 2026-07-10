// ECPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.asn1.sec.ECPrivateKey
// 模块: bouncycastle::asn1::sec

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERTags
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::util::BigIntegers
use std::math

class ECPrivateKey {

    static public func getInstance(obj: Any): ECPrivateKey {
    if (obj instanceof ECPrivateKey)        {
            return (ECPrivateKey) {
        obj
    }
    if (obj != null)        {
            return new ECPrivateKey(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): ECPrivateKey {
    return new ECPrivateKey(ASN1Sequence.getTagged(taggedObject, declaredExplicit))
    }

    public func getKey(): BigInt {
    return BigInt(1, getPrivateKey().getOctets())
    }

    public func getPrivateKey(): ASN1OctetString {
    return (seq.getObjectAt(1) as ASN1OctetString)
    }

    public func getPublicKey(): ASN1BitString {
    return (getObjectInTag(1, BERTags.BIT_STRING) as ASN1BitString)
    }

    public func getParametersObject(): ASN1Object {
    return getObjectInTag(0, -1)
    }

    public func getObjectInTag(tagNo: Int64, baseTagNo: Int64): ASN1Object {
    for (i in 0..count) {
        let element: ASN1Encodable = seq.getObjectAt(i)
        let taggedObject: ASN1TaggedObject = ASN1TaggedObject.getContextOptional(element, tagNo)
        if (taggedObject != null)            {
                return baseTagNo < 0
                    ? taggedObject.getExplicitBaseObject().toASN1Primitive()
                    : taggedObject.getBaseUniversal(true, baseTagNo) {
        }
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return seq
    }

}