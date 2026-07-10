// EcSignature.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.basetypes.EcSignature
// 模块: bouncycastle::oer::its::etsi102941::basetypes

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataEncrypted
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataSignedExternalPayload

class EcSignature {

    static public func getInstance(o: Any): EcSignature {
    if (o instanceof EcSignature)        {
            return (EcSignature) {
        o
    }
    if (o != null)        {
            return new EcSignature(ASN1TaggedObject.getContextInstance(o)) {
    }
    return null
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getEcSignature(): ASN1Encodable {
    return _ecSignature
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, _ecSignature)
    }

}