// RecipientEncryptedKey.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.RecipientEncryptedKey
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence

class RecipientEncryptedKey {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): RecipientEncryptedKey {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getIdentifier(): KeyAgreeRecipientIdentifier {
    return identifier
    }

    public func getEncryptedKey(): ASN1OctetString {
    return encryptedKey
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(identifier, encryptedKey)
    }

}