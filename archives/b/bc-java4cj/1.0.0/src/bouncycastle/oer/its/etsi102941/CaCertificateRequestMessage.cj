// CaCertificateRequestMessage.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.CaCertificateRequestMessage
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataSigned
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content

class CaCertificateRequestMessage {

    static public func getInstance(o: Any): CaCertificateRequestMessage {
    if (o instanceof CaCertificateRequestMessage)        {
            return (CaCertificateRequestMessage) {
        o
    }
    if (o != null)        {
            return new CaCertificateRequestMessage(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}