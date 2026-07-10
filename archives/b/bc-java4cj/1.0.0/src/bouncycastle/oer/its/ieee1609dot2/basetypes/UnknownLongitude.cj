// UnknownLongitude.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.UnknownLongitude
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Integer

class UnknownLongitude {

    static public func getInstance(o: Any): UnknownLongitude {
    if (o instanceof UnknownLongitude)        {
            return (UnknownLongitude) {
        o
    }
    if (o != null)        {
            ASN1Integer integer = ASN1Integer.getInstance(o);
            if (integer.getValue().intValue() != 1800000001)
            {
                throw new IllegalArgumentException("value " + integer.getValue() + " is not 1800000001") {
        ;
            }
            return INSTANCE
    }
    return null
    }

}