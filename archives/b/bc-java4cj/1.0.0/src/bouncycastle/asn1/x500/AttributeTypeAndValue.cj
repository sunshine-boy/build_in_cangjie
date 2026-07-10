// AttributeTypeAndValue.cj — 自动翻译
// 源: org.bouncycastle.asn1.x500.AttributeTypeAndValue
// 模块: bouncycastle::asn1::x500

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class for {

    static public func getInstance(o: Any): AttributeTypeAndValue {
    if (o instanceof AttributeTypeAndValue)        {
            return (AttributeTypeAndValue) {
        o
    }
    else if (o != null)        {
            return new AttributeTypeAndValue(ASN1Sequence.getInstance(o));
        }
    throw new IllegalArgumentException("null value in getInstance()")
    }

    public func getType(): ASN1ObjectIdentifier {
    return type
    }

    public func getValue(): ASN1Encodable {
    return value
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(type, value)
    }

}