// OneEightyDegreeInt.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.OneEightyDegreeInt
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use std::math

class OneEightyDegreeInt {

    public func toASN1Primitive(): ASN1Primitive {
    return ASN1Integer(value)
    }

    public func getValue(): BigInt {
    return value
    }

    static public func getInstance(o: Any): OneEightyDegreeInt {
    if (o instanceof OneEightyDegreeInt)        {
            return (OneEightyDegreeInt) {
        o
    }
    if (o != null)        {
            return new OneEightyDegreeInt(ASN1Integer.getInstance(o)) {
    }
    return null
    }

    static public func assertValue(bi: BigInt): BigInt {
    return bi
    }

}