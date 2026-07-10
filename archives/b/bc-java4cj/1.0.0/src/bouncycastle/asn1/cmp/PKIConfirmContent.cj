// PKIConfirmContent.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.PKIConfirmContent
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Null
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DERNull

class PKIConfirmContent {

    static public func getInstance(o: Any): PKIConfirmContent {
    if (o == null || o instanceof PKIConfirmContent)        {
            return (PKIConfirmContent) {
        o
    }
    if (o instanceof ASN1Null)        {
            return new PKIConfirmContent((ASN1Null)o) {
    }
    throw new IllegalArgumentException("Invalid object: " + o.type.getName())
    }

    public func toASN1Primitive(): ASN1Primitive {
    return val
    }

}