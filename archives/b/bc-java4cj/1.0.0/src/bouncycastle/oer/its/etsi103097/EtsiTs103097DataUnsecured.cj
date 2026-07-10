// EtsiTs103097DataUnsecured.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi103097.EtsiTs103097DataUnsecured
// 模块: bouncycastle::oer::its::etsi103097

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content

class EtsiTs103097DataUnsecured {

    static public func getInstance(o: Any): EtsiTs103097DataUnsecured {
    if (o instanceof EtsiTs103097DataUnsecured)        {
            return (EtsiTs103097DataUnsecured) {
        o
    }
    if (o != null)        {
            return new EtsiTs103097DataUnsecured(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}