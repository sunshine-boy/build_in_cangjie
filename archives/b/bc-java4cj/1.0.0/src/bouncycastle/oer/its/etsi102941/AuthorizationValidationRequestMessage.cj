// AuthorizationValidationRequestMessage.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.AuthorizationValidationRequestMessage
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataSignedAndEncryptedUnicast
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content

class AuthorizationValidationRequestMessage {

    static public func getInstance(o: Any): AuthorizationValidationRequestMessage {
    if (o instanceof AuthorizationValidationRequestMessage)        {
            return (AuthorizationValidationRequestMessage) {
        o
    }
    if (o != null)        {
            return new AuthorizationValidationRequestMessage(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}