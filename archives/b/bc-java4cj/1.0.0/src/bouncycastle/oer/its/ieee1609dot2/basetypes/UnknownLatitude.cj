// UnknownLatitude.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.UnknownLatitude
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Integer

class UnknownLatitude {

    static public func getInstance(o: Any): UnknownLatitude {
    if (o instanceof UnknownLatitude)        {
            return (UnknownLatitude) {
        o
    }
    if (o != null)        {
            ASN1Integer integer = ASN1Integer.getInstance(o);
            if (integer.getValue().intValue() != 900000001)
            {
                throw new IllegalArgumentException("value " + integer.getValue() + " is not unknown value of 900000001") {
        ;
            }
            return INSTANCE
    }
    return null
    }

}