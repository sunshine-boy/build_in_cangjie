// Attributes.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.Attributes
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DLSet

class Attributes {

    static public func getInstance(obj: Any): Attributes {
    if (obj instanceof Attributes)        {
            return (Attributes) {
        obj
    }
    else if (obj != null)        {
            return new Attributes(ASN1Set.getInstance(obj));
        }
    return null
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): Attributes {
    return new Attributes(ASN1Set.getTagged(taggedObject, declaredExplicit))
    }

    public func getAttributes(): Array<Attribute> {
    let rv: Array<Attribute> = Array<Attribute>(attributes.size)
    var i = 0
    while (i != rv.size) {
        rv[i] = Attribute.getInstance(attributes.getObjectAt(i))
        i++
    }
    return rv
    }

    public func toASN1Primitive(): ASN1Primitive {
    return attributes
    }

}