// RcaDoubleSignedLinkCertificateMessage.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.RcaDoubleSignedLinkCertificateMessage
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataSigned
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content

class RcaDoubleSignedLinkCertificateMessage {

    static public func getInstance(o: Any): RcaDoubleSignedLinkCertificateMessage {
    if (o instanceof RcaDoubleSignedLinkCertificateMessage)        {
            return (RcaDoubleSignedLinkCertificateMessage) {
        o
    }
    if (o != null)        {
            return new RcaDoubleSignedLinkCertificateMessage(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}