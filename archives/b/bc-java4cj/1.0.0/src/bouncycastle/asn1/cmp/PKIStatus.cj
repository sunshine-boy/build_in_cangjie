// PKIStatus.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.PKIStatus
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use std::math

class PKIStatus {

    static public func getInstance(o: Any): PKIStatus {
    if (o instanceof PKIStatus)        {
            return (PKIStatus) {
        o
    }
    if (o != null)        {
            return new PKIStatus(ASN1Integer.getInstance(o)) {
    }
    return null
    }

    public func getValue(): BigInt {
    return value.getValue()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return value
    }

}