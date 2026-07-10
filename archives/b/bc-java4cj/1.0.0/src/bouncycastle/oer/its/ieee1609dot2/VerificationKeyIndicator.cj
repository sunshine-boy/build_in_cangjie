// VerificationKeyIndicator.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.VerificationKeyIndicator
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::oer::its::ieee1609dot2::basetypes::EccP256CurvePoint
use bouncycastle::oer::its::ieee1609dot2::basetypes::PublicVerificationKey

class VerificationKeyIndicator {

    static public func verificationKey(value: PublicVerificationKey): VerificationKeyIndicator {
    return VerificationKeyIndicator(verificationKey, value)
    }

    static public func reconstructionValue(value: EccP256CurvePoint): VerificationKeyIndicator {
    return VerificationKeyIndicator(reconstructionValue, value)
    }

    static public func getInstance(src: Any): VerificationKeyIndicator {
    if (src instanceof VerificationKeyIndicator)        {
            return (VerificationKeyIndicator) {
        src
    }
    if (src != null)        {
            return new VerificationKeyIndicator(ASN1TaggedObject.getContextInstance(src)) {
    }
    return null
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getVerificationKeyIndicator(): ASN1Encodable {
    return verificationKeyIndicator
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, verificationKeyIndicator)
    }

}