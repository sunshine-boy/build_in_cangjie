// EtsiTs102941DeltaCtlRequest.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi103097.extension.EtsiTs102941DeltaCtlRequest
// 模块: bouncycastle::oer::its::etsi103097::extension

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId8

class EtsiTs102941DeltaCtlRequest {

    static public func getInstance(o: Any): EtsiTs102941DeltaCtlRequest {
    if (o instanceof EtsiTs102941DeltaCtlRequest)        {
            return (EtsiTs102941DeltaCtlRequest) {
        o
    }
    if (o != null)        {
            return new EtsiTs102941DeltaCtlRequest(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}