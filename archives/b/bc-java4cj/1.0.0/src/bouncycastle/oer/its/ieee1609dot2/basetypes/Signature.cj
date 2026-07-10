// Signature.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.Signature
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject

class Signature {

    static public func ecdsaNistP256Signature(v: EcdsaP256Signature): Signature {
    return Signature(ecdsaNistP256Signature, v)
    }

    static public func ecdsaBrainpoolP256r1Signature(v: EcdsaP256Signature): Signature {
    return Signature(ecdsaBrainpoolP256r1Signature, v)
    }

    static public func ecdsaBrainpoolP384r1Signature(v: EcdsaP384Signature): Signature {
    return Signature(ecdsaBrainpoolP384r1Signature, v)
    }

    static public func getInstance(objectAt: Any): Signature {
    if (objectAt instanceof Signature)        {
            return (Signature) {
        objectAt
    }
    if (objectAt != null)        {
            return new Signature(ASN1TaggedObject.getContextInstance(objectAt)) {
    }
    return null
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getSignature(): ASN1Encodable {
    return signature
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, signature)
    }

}