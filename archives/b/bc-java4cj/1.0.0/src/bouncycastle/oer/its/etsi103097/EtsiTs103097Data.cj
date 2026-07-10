// EtsiTs103097Data.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi103097.EtsiTs103097Data
// 模块: bouncycastle::oer::its::etsi103097

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Data
use bouncycastle::oer::its::ieee1609dot2::basetypes::UINT8

class EtsiTs103097Data {

    static public func getInstance(o: Any): EtsiTs103097Data {
    if (o instanceof EtsiTs103097Data)        {
            return (EtsiTs103097Data) {
        o
    }
    if (o != null)        {
            return new EtsiTs103097Data(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}