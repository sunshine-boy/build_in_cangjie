// CounterSignature.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.CounterSignature
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ieee1609dot2::basetypes::UINT8

class CounterSignature {

    static public func getInstance(src: Any): Ieee1609Dot2Data {
    if (src instanceof Ieee1609Dot2Data)        {
            return (Ieee1609Dot2Data) {
        src
    }
    if (src != null)        {
            return new CounterSignature(ASN1Sequence.getInstance(src)) {
    }
    return null
    }

}