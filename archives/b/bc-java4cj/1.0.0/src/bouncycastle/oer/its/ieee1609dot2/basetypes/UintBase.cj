// UintBase.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.UintBase
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use std::math

class UintBase {

    public func getValue(): BigInt {
    return value
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ASN1Integer(value)
    }

}