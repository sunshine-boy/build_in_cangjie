// EtsiTs103097DataEncrypted.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi103097.EtsiTs103097DataEncrypted
// 模块: bouncycastle::oer::its::etsi103097

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content

class EtsiTs103097DataEncrypted {

    static public func getInstance(o: Any): EtsiTs103097DataEncrypted {
    if (o instanceof EtsiTs103097DataEncrypted)        {
            return (EtsiTs103097DataEncrypted) {
        o
    }
    if (o != null)        {
            return new EtsiTs103097DataEncrypted(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}