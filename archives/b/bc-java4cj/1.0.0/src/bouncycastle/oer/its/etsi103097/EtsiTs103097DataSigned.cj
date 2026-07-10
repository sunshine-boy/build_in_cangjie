// EtsiTs103097DataSigned.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi103097.EtsiTs103097DataSigned
// 模块: bouncycastle::oer::its::etsi103097

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content

class EtsiTs103097DataSigned {

    static public func getInstance(o: Any): EtsiTs103097DataSigned {
    if (o instanceof EtsiTs103097DataSigned)        {
            return (EtsiTs103097DataSigned) {
        o
    }
    if (o != null)        {
            return new EtsiTs103097DataSigned(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}