// NinetyDegreeInt.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.NinetyDegreeInt
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use std::math

class NinetyDegreeInt {

    public func getValue(): BigInt {
    return value
    }

    static public func getInstance(o: Any): NinetyDegreeInt {
    if (o instanceof NinetyDegreeInt)        {
            return (NinetyDegreeInt) {
        o
    }
    if (o != null)        {
            return new NinetyDegreeInt(ASN1Integer.getInstance(o)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ASN1Integer(value)
    }

}