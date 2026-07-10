// KeyAgreeRecipientIdentifier.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.KeyAgreeRecipientIdentifier
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1Util
use bouncycastle::asn1::DERTaggedObject

class KeyAgreeRecipientIdentifier {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): KeyAgreeRecipientIdentifier {
    if (!explicit)        {
            throw new IllegalArgumentException("choice item must be explicitly tagged") {
    }
    return getInstance(obj.getExplicitBaseObject())
    }

    public func getIssuerAndSerialNumber(): IssuerAndSerialNumber {
    return issuerSerial
    }

    public func getRKeyID(): RecipientKeyIdentifier {
    return rKeyID
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (issuerSerial != null)        {
            return issuerSerial.toASN1Primitive() {
    }
    return DERTaggedObject(false, 0, rKeyID)
    }

}