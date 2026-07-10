// EtsiTs103097DataSignedExternalPayload.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi103097.EtsiTs103097DataSignedExternalPayload
// 模块: bouncycastle::oer::its::etsi103097

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content

class EtsiTs103097DataSignedExternalPayload {

    static public func getInstance(o: Any): EtsiTs103097DataSignedExternalPayload {
    if (o instanceof EtsiTs103097DataSignedExternalPayload)        {
            return (EtsiTs103097DataSignedExternalPayload) {
        o
    }
    if (o != null)        {
            return new EtsiTs103097DataSignedExternalPayload(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}