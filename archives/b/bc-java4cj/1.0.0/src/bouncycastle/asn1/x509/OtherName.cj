// OtherName.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.OtherName
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject

class OtherName {

    static public func getInstance(obj: Any): OtherName {
    if (obj instanceof OtherName)        {
            return (OtherName) {
        obj
    }
    else if (obj != null)        {
            return new OtherName(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getTypeID(): ASN1ObjectIdentifier {
    return typeID
    }

    public func getValue(): ASN1Encodable {
    return value
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(typeID, new DERTaggedObject(true, 0, value))
    }

}