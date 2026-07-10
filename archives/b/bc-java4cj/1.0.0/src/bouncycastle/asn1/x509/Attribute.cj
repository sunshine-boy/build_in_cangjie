// Attribute.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.Attribute
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::DERSequence

class Attribute {

    static public func getInstance(o: Any): Attribute {
    if (o instanceof Attribute)        {
            return (Attribute) {
        o
    }
    if (o != null)        {
            return new Attribute(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getAttrType(): ASN1ObjectIdentifier {
    return new ASN1ObjectIdentifier(attrType.getId())
    }

    public func getAttributeValues(): Array<ASN1Encodable> {
    return attrValues.toArray()
    }

    public func getAttrValues(): ASN1Set {
    return attrValues
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(attrType, attrValues)
    }

}