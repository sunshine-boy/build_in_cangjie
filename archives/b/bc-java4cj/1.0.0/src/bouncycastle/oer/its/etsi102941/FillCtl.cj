// FillCtl.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.FillCtl
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::etsi102941::basetypes::Version
use bouncycastle::oer::its::ieee1609dot2::basetypes::Time32
use bouncycastle::oer::its::ieee1609dot2::basetypes::UINT8

class FillCtl {

    static public func getInstance(o: Any): FillCtl {
    if (o instanceof FillCtl)        {
            return (FillCtl) {
        o
    }
    if (o != null)        {
            return new FillCtl(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}