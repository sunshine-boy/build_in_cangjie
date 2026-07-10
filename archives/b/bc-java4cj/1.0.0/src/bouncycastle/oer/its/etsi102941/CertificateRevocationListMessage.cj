// CertificateRevocationListMessage.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.CertificateRevocationListMessage
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataSigned
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content

class CertificateRevocationListMessage {

    static public func getInstance(o: Any): CertificateRevocationListMessage {
    if (o instanceof CertificateRevocationListMessage)        {
            return (CertificateRevocationListMessage) {
        o
    }
    if (o != null)        {
            return new CertificateRevocationListMessage(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}