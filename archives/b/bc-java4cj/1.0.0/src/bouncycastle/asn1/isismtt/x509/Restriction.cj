// Restriction.cj — 自动翻译
// 源: org.bouncycastle.asn1.isismtt.x509.Restriction
// 模块: bouncycastle::asn1::isismtt::x509

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::x500::DirectoryString

class Restriction {

    static public func getInstance(obj: Any): Restriction {
    if (obj instanceof Restriction)        {
            return (Restriction) {
        obj
    }
    if (obj != null)        {
            return new Restriction(DirectoryString.getInstance(obj)) {
    }
    return null
    }

    public func getRestriction(): DirectoryString {
    return restriction
    }

    public func toASN1Primitive(): ASN1Primitive {
    return restriction.toASN1Primitive()
    }

}