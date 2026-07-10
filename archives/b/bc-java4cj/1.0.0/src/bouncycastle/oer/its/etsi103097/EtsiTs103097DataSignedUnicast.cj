// EtsiTs103097DataSignedUnicast.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi103097.EtsiTs103097DataSignedUnicast
// 模块: bouncycastle::oer::its::etsi103097

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content

class EtsiTs103097DataSignedUnicast {

    static public func getInstance(o: Any): EtsiTs103097DataSignedUnicast {
    if (o instanceof EtsiTs103097DataSignedUnicast)        {
            return (EtsiTs103097DataSignedUnicast) {
        o
    }
    if (o != null)        {
            return new EtsiTs103097DataSignedUnicast(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}