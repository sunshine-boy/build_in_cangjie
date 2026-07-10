// ExtensionReq.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.ExtensionReq
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::Extension

class ExtensionReq {

    static public func getInstance(obj: Any): ExtensionReq {
    if (obj instanceof ExtensionReq)        {
            return (ExtensionReq) {
        obj
    }
    if (obj != null)        {
            return new ExtensionReq(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getExtensions(): Array<Extension> {
    return Utils.clone(extensions)
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(extensions)
    }

}