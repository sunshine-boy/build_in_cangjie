// AdditionalParams.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2dot1.AdditionalParams
// 模块: bouncycastle::oer::its::ieee1609dot2dot1

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::oer::its::ieee1609dot2::basetypes::PublicEncryptionKey

class AdditionalParams {

    static public func getInstance(o: Any): AdditionalParams {
    if (o instanceof AdditionalParams)        {
            return (AdditionalParams) {
        o
    }
    if (o != null)        {
            return new AdditionalParams(ASN1TaggedObject.getContextInstance(o)) {
    }
    return null
    }

    static public func original(value: ButterflyParamsOriginal): AdditionalParams {
    return AdditionalParams(original, value)
    }

    static public func unified(exp: ButterflyExpansion): AdditionalParams {
    return AdditionalParams(unified, exp)
    }

    static public func compactUnified(exp: ButterflyExpansion): AdditionalParams {
    return AdditionalParams(compactUnified, exp)
    }

    static public func encryptionKey(pek: PublicEncryptionKey): AdditionalParams {
    return AdditionalParams(encryptionKey, pek)
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getAdditionalParams(): ASN1Encodable {
    return additionalParams
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, additionalParams)
    }

}