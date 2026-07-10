// EtsiTs103097DataEncryptedUnicast.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi103097.EtsiTs103097DataEncryptedUnicast
// 模块: bouncycastle::oer::its::etsi103097

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content

class EtsiTs103097DataEncryptedUnicast {

    static public func getInstance(o: Any): EtsiTs103097DataEncryptedUnicast {
    if (o instanceof EtsiTs103097DataEncrypted)        {
            return (EtsiTs103097DataEncryptedUnicast) {
        o
    }
    if (o != null)        {
            return new EtsiTs103097DataEncryptedUnicast(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}