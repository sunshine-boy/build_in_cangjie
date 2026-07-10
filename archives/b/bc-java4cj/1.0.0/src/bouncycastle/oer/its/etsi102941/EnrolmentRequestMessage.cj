// EnrolmentRequestMessage.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.EnrolmentRequestMessage
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataSignedAndEncryptedUnicast
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content

class EnrolmentRequestMessage {

    static public func getInstance(o: Any): EnrolmentRequestMessage {
    if (o instanceof EnrolmentRequestMessage)        {
            return (EnrolmentRequestMessage) {
        o
    }
    if (o != null)        {
            return new EnrolmentRequestMessage(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}