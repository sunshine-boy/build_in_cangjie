// KeyPurposeId.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.KeyPurposeId
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive

class KeyPurposeId {

    static public func getInstance(o: Any): KeyPurposeId {
    if (o instanceof KeyPurposeId)        {
            return (KeyPurposeId) {
        o
    }
    else if (o != null)        {
            return new KeyPurposeId(ASN1ObjectIdentifier.getInstance(o));
        }
    return null
    }

    public func toOID(): ASN1ObjectIdentifier {
    return id
    }

    public func toASN1Primitive(): ASN1Primitive {
    return id
    }

    public func getId(): String {
    return id.getId()
    }

    public func toString(): String {
    return id.toString()
    }

}