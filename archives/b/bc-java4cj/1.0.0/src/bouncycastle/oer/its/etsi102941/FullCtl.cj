// FullCtl.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.FullCtl
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::etsi102941::basetypes::Version
use bouncycastle::oer::its::ieee1609dot2::basetypes::Time32
use bouncycastle::oer::its::ieee1609dot2::basetypes::UINT8

class FullCtl {

    static public func getInstance(o: Any): FullCtl {
    if (o instanceof FullCtl)        {
            return (FullCtl) {
        o
    }
    if (o != null)        {
            return new FullCtl(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}