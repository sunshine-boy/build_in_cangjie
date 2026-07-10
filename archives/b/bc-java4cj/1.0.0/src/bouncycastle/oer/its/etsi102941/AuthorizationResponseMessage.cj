// AuthorizationResponseMessage.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.AuthorizationResponseMessage
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataEncryptedUnicast
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content

class AuthorizationResponseMessage {

    static public func getInstance(o: Any): AuthorizationResponseMessage {
    if (o instanceof AuthorizationResponseMessage)        {
            return (AuthorizationResponseMessage) {
        o
    }
    if (o != null)        {
            return new AuthorizationResponseMessage(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}