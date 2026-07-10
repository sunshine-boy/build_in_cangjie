// ContentIdentifier.cj — 自动翻译
// 源: org.bouncycastle.asn1.ess.ContentIdentifier
// 模块: bouncycastle::asn1::ess

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DEROctetString

class ContentIdentifier {

    static public func getInstance(o: Any): ContentIdentifier {
    if (o instanceof ContentIdentifier)        {
            return (ContentIdentifier) {
        o
    }
    else if (o != null)        {
            return new ContentIdentifier(ASN1OctetString.getInstance(o));
        }
    return null
    }

    public func getValue(): ASN1OctetString {
    return value
    }

    public func toASN1Primitive(): ASN1Primitive {
    return value
    }

}