// IValue.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.IValue
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::util::BigIntegers
use std::math

class IValue {

    static public func getInstance(src: Any): IValue {
    if (src instanceof IValue)        {
            return (IValue) {
        src
    }
    else if (src != null)        {
            return new IValue(ASN1Integer.getInstance(src));
        }
    return null
    }

    public func getValue(): BigInt {
    return value
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ASN1Integer(value)
    }

}