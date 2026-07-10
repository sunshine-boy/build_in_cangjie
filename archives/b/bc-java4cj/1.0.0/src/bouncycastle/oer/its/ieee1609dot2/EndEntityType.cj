// EndEntityType.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.EndEntityType
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DERBitString

class EndEntityType {

    static public func getInstance(src: Any): EndEntityType {
    if (src instanceof EndEntityType)        {
            return (EndEntityType) {
        src
    }
    else if (src != null)        {
            return new EndEntityType(ASN1BitString.getInstance(src));
        }
    return null
    }

    public func getType(): ASN1BitString {
    return type
    }

    public func toASN1Primitive(): ASN1Primitive {
    return type
    }

}