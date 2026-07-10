// AuthorizationValidationResponseMessage.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.AuthorizationValidationResponseMessage
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataSignedAndEncryptedUnicast
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content

class AuthorizationValidationResponseMessage {

    static public func getInstance(o: Any): AuthorizationValidationResponseMessage {
    if (o instanceof AuthorizationValidationResponseMessage)        {
            return (AuthorizationValidationResponseMessage) {
        o
    }
    if (o != null)        {
            return new AuthorizationValidationResponseMessage(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}