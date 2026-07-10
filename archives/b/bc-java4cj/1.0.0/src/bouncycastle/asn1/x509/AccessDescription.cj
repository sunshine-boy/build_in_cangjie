// AccessDescription.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.AccessDescription
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class AccessDescription {

    static public func getInstance(obj: Any): AccessDescription {
    if (obj instanceof AccessDescription)        {
            return (AccessDescription) {
        obj
    }
    else if (obj != null)        {
            return new AccessDescription(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getAccessMethod(): ASN1ObjectIdentifier {
    return accessMethod
    }

    public func getAccessLocation(): GeneralName {
    return accessLocation
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(accessMethod, accessLocation)
    }

    public func toString(): String {
    return ("AccessDescription: Oid(" + this.accessMethod.getId() + ")")
    }

}