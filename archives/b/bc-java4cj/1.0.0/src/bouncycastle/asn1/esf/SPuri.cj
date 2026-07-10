// SPuri.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.SPuri
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1Primitive

class SPuri {

    static public func getInstance(obj: Any): SPuri {
    if (obj instanceof SPuri)        {
            return (SPuri) {
        obj
    }
    else if (obj instanceof ASN1IA5String)        {
            return new SPuri(ASN1IA5String.getInstance(obj));
        }
    return null
    }

    public func getUriIA5(): ASN1IA5String {
    return uri
    }

    public func toASN1Primitive(): ASN1Primitive {
    return uri.toASN1Primitive()
    }

}