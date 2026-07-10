// Extension.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi103097.extension.Extension
// 模块: bouncycastle::oer::its::etsi103097::extension

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class Extension {

    static public func etsiTs102941CrlRequest(request: EtsiTs102941CrlRequest): Extension {
    return Extension(etsiTs102941CrlRequestId, request)
    }

    static public func etsiTs102941DeltaCtlRequest(request: EtsiTs102941DeltaCtlRequest): Extension {
    return Extension(etsiTs102941DeltaCtlRequestId, request)
    }

    static public func getInstance(o: Any): Extension {
    if (o instanceof Extension)        {
            return (Extension) {
        o
    }
    if (o != null)        {
            return new Extension(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(id, content)
    }

    public func getId(): ExtId {
    return id
    }

    public func getContent(): ASN1Encodable {
    return content
    }

}