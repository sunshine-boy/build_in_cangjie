// OtherKeyAttribute.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.OtherKeyAttribute
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class OtherKeyAttribute {

    static public func getInstance(o: Any): OtherKeyAttribute {
    if (o instanceof OtherKeyAttribute)        {
            return (OtherKeyAttribute) {
        o
    }
    if (o != null)        {
            return new OtherKeyAttribute(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getKeyAttrId(): ASN1ObjectIdentifier {
    return keyAttrId
    }

    public func getKeyAttr(): ASN1Encodable {
    return keyAttr
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(keyAttrId)
    if (keyAttr != null)        {
            v.add(keyAttr) {
    }
    return DERSequence(v)
    }

}