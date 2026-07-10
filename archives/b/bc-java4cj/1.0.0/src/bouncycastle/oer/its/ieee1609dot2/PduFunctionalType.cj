// PduFunctionalType.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.PduFunctionalType
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use std::math

class PduFunctionalType {

    static public func getInstance(src: Any): PduFunctionalType {
    if (src instanceof PduFunctionalType)        {
            return (PduFunctionalType) {
        src
    }
    if (src != null)        {
            return new PduFunctionalType(ASN1Integer.getInstance(src)) {
    }
    return null
    }

    public func getFunctionalType(): BigInt {
    return functionalType
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ASN1Integer(functionalType)
    }

    static public func assertValue(value: BigInt): BigInt {
    if (value.sign() < 0)        {
            throw new IllegalArgumentException("value less than 0") {
    }
    if (value.compareTo(MAX) > 0)        {
            throw new IllegalArgumentException("value exceeds " + MAX) {
    }
    return value
    }

}