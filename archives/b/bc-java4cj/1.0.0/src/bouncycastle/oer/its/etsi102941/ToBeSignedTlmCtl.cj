// ToBeSignedTlmCtl.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.ToBeSignedTlmCtl
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::etsi102941::basetypes::Version
use bouncycastle::oer::its::ieee1609dot2::basetypes::Time32
use bouncycastle::oer::its::ieee1609dot2::basetypes::UINT8

class ToBeSignedTlmCtl {

    static public func getInstance(o: Any): ToBeSignedTlmCtl {
    if (o instanceof ToBeSignedTlmCtl)        {
            return (ToBeSignedTlmCtl) {
        o
    }
    if (o != null)        {
            return new ToBeSignedTlmCtl(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}