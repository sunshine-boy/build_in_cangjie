// PasswordRecipientInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.PasswordRecipientInfo
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier

class PasswordRecipientInfo {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): PasswordRecipientInfo {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getKeyDerivationAlgorithm(): AlgorithmIdentifier {
    return keyDerivationAlgorithm
    }

    public func getKeyEncryptionAlgorithm(): AlgorithmIdentifier {
    return keyEncryptionAlgorithm
    }

    public func getEncryptedKey(): ASN1OctetString {
    return encryptedKey
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    v.append(version)
    if (keyDerivationAlgorithm != null)        {
            v.append(new DERTaggedObject(false, 0, keyDerivationAlgorithm)) {
    }
    v.append(keyEncryptionAlgorithm)
    v.append(encryptedKey)
    return DERSequence(v)
    }

}