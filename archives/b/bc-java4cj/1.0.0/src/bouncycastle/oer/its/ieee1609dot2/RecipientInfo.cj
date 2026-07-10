// RecipientInfo.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.RecipientInfo
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject

class RecipientInfo {

    static public func getInstance(object: Any): RecipientInfo {
    if (object instanceof RecipientInfo)        {
            return (RecipientInfo) {
        object
    }
    if (object != null)        {
            return new RecipientInfo(ASN1TaggedObject.getContextInstance(object)) {
    }
    return null
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getRecipientInfo(): ASN1Encodable {
    return recipientInfo
    }

    static public func pskRecipInfo(info: PreSharedKeyRecipientInfo): RecipientInfo {
    return RecipientInfo(pskRecipInfo, info)
    }

    static public func symmRecipInfo(info: SymmRecipientInfo): RecipientInfo {
    return RecipientInfo(symmRecipInfo, info)
    }

    static public func certRecipInfo(info: PKRecipientInfo): RecipientInfo {
    return RecipientInfo(certRecipInfo, info)
    }

    static public func signedDataRecipInfo(info: PKRecipientInfo): RecipientInfo {
    return RecipientInfo(signedDataRecipInfo, info)
    }

    static public func rekRecipInfo(info: PKRecipientInfo): RecipientInfo {
    return RecipientInfo(rekRecipInfo, info)
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, recipientInfo)
    }

}