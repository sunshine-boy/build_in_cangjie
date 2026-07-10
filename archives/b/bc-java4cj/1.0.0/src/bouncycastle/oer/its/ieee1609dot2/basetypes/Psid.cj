// Psid.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.Psid
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use std::math

class Psid {

    public func getPsid(): BigInt {
    return psid
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ASN1Integer(psid)
    }

    static public func getInstance(o: Any): Psid {
    if (o instanceof Psid)        {
            return (Psid) {
        o
    }
    if (o != null)        {
            return new Psid(ASN1Integer.getInstance(o).getValue()) {
    }
    return null
    }

}