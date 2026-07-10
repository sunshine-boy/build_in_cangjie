// EtsiTs103097DataSignedAndEncryptedUnicast.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi103097.EtsiTs103097DataSignedAndEncryptedUnicast
// 模块: bouncycastle::oer::its::etsi103097

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content

class EtsiTs103097DataSignedAndEncryptedUnicast {

    static public func getInstance(o: Any): EtsiTs103097DataSignedAndEncryptedUnicast {
    if (o instanceof EtsiTs103097DataSignedAndEncryptedUnicast)        {
            return (EtsiTs103097DataSignedAndEncryptedUnicast) {
        o
    }
    if (o != null)        {
            return new EtsiTs103097DataSignedAndEncryptedUnicast(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}