// InnerEcRequestSignedForPop.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.InnerEcRequestSignedForPop
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataSigned
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content

class InnerEcRequestSignedForPop {

    static public func getInstance(o: Any): InnerEcRequestSignedForPop {
    if (o instanceof InnerEcRequestSignedForPop)        {
            return (InnerEcRequestSignedForPop) {
        o
    }
    if (o != null)        {
            return new InnerEcRequestSignedForPop(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}