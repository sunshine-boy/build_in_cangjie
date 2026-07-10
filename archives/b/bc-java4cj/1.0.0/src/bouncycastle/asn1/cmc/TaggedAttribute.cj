// TaggedAttribute.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.TaggedAttribute
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::DERSequence

class TaggedAttribute {

    static public func getInstance(o: Any): TaggedAttribute {
    if (o instanceof TaggedAttribute)        {
            return (TaggedAttribute) {
        o
    }
    if (o != null)        {
            return new TaggedAttribute(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getBodyPartID(): BodyPartID {
    return bodyPartID
    }

    public func getAttrType(): ASN1ObjectIdentifier {
    return attrType
    }

    public func getAttrValues(): ASN1Set {
    return attrValues
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(new ASN1Encodable[]{bodyPartID, attrType, attrValues}
    )
    }

}