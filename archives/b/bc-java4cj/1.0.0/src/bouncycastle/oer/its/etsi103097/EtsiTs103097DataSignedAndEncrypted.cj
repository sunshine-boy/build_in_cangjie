// EtsiTs103097DataSignedAndEncrypted.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi103097.EtsiTs103097DataSignedAndEncrypted
// 模块: bouncycastle::oer::its::etsi103097

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content

class EtsiTs103097DataSignedAndEncrypted {

    static public func getInstance(o: Any): EtsiTs103097DataSignedAndEncrypted {
    if (o instanceof EtsiTs103097DataSignedAndEncrypted)        {
            return (EtsiTs103097DataSignedAndEncrypted) {
        o
    }
    if (o != null)        {
            return new EtsiTs103097DataSignedAndEncrypted(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}