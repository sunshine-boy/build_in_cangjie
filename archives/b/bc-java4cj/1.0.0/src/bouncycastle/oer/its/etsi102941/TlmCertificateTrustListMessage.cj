// TlmCertificateTrustListMessage.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.TlmCertificateTrustListMessage
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataSigned
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content

class TlmCertificateTrustListMessage {

    static public func getInstance(o: Any): TlmCertificateTrustListMessage {
    if (o instanceof TlmCertificateTrustListMessage)        {
            return (TlmCertificateTrustListMessage) {
        o
    }
    if (o != null)        {
            return new TlmCertificateTrustListMessage(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}