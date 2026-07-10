// KeyAgreeRecipientInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.KeyAgreeRecipientInfo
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

class KeyAgreeRecipientInfo {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): KeyAgreeRecipientInfo {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getOriginator(): OriginatorIdentifierOrKey {
    return originator
    }

    public func getUserKeyingMaterial(): ASN1OctetString {
    return ukm
    }

    public func getKeyEncryptionAlgorithm(): AlgorithmIdentifier {
    return keyEncryptionAlgorithm
    }

    public func getRecipientEncryptedKeys(): ASN1Sequence {
    return recipientEncryptedKeys
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(5)
    v.append(version)
    v.append(new DERTaggedObject(true, 0, originator))
    if (ukm != null)        {
            v.append(new DERTaggedObject(true, 1, ukm)) {
    }
    v.append(keyEncryptionAlgorithm)
    v.append(recipientEncryptedKeys)
    return DERSequence(v)
    }

}