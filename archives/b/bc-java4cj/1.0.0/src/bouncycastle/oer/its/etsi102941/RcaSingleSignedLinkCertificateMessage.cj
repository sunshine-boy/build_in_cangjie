// RcaSingleSignedLinkCertificateMessage.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.RcaSingleSignedLinkCertificateMessage
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataSigned
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content

class RcaSingleSignedLinkCertificateMessage {

    static public func getInstance(o: Any): RcaSingleSignedLinkCertificateMessage {
    if (o instanceof RcaSingleSignedLinkCertificateMessage)        {
            return (RcaSingleSignedLinkCertificateMessage) {
        o
    }
    if (o != null)        {
            return new RcaSingleSignedLinkCertificateMessage(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}