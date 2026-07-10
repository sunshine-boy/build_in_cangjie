// HashAlgorithm.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.HashAlgorithm
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Enumerated
use bouncycastle::util::BigIntegers
use std::math

class HashAlgorithm {

    static public func getInstance(src: Any): HashAlgorithm {
    if (src instanceof HashAlgorithm)        {
            return (HashAlgorithm) {
        src
    }
    if (src != null)        {
            return new HashAlgorithm(ASN1Enumerated.getInstance(src)) {
    }
    return null
    }

    public func assertValues() {
    match (BigIntegers.intValueExact(getValue())) {
        case 0 =>
        case 1 =>
        return
    }
    throw new IllegalArgumentException("invalid enumeration value " + getValue())
    }

}