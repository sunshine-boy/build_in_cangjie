// AuthorizationRequestMessageWithPop.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.AuthorizationRequestMessageWithPop
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataEncryptedUnicast
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content

class AuthorizationRequestMessageWithPop {

    static public func getInstance(o: Any): AuthorizationRequestMessageWithPop {
    if (o instanceof AuthorizationRequestMessageWithPop)        {
            return (AuthorizationRequestMessageWithPop) {
        o
    }
    if (o != null)        {
            return new AuthorizationRequestMessageWithPop(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}