// RcaCertificateTrustListMessage.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.RcaCertificateTrustListMessage
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataSigned
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content

class RcaCertificateTrustListMessage {

    static public func getInstance(o: Any): RcaCertificateTrustListMessage {
    if (o instanceof RcaCertificateTrustListMessage)        {
            return (RcaCertificateTrustListMessage) {
        o
    }
    if (o != null)        {
            return new RcaCertificateTrustListMessage(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}