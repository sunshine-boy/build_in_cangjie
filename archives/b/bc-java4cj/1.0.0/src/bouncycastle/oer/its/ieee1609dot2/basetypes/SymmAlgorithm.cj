// SymmAlgorithm.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.SymmAlgorithm
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Enumerated
use bouncycastle::util::BigIntegers
use std::math

class SymmAlgorithm {

    public func assertValues() {
    match (BigIntegers.intValueExact(getValue())) {
        case 0 =>
        return
    }
    throw new IllegalArgumentException("invalid enumeration value " + getValue())
    }

    static public func getInstance(src: Any): SymmAlgorithm {
    if (src instanceof SymmAlgorithm)        {
            return (SymmAlgorithm) {
        src
    }
    if (src != null)        {
            return new SymmAlgorithm(ASN1Enumerated.getInstance(src)) {
    }
    return null
    }

}