// Url.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.Url
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DERIA5String

class Url {

    static public func getInstance(o: Any): Url {
    if (o instanceof Url)        {
            return (Url) {
        o
    }
    if (o != null)        {
            return new Url(ASN1IA5String.getInstance(o)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERIA5String(url)
    }

    public func getUrl(): String {
    return url
    }

}