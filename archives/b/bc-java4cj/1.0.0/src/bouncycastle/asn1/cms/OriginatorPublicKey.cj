// OriginatorPublicKey.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.OriginatorPublicKey
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier

class OriginatorPublicKey {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): OriginatorPublicKey {
    return new OriginatorPublicKey(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getAlgorithm(): AlgorithmIdentifier {
    return algorithm
    }

    public func getPublicKey(): DERBitString {
    return DERBitString.convert(publicKey)
    }

    public func getPublicKeyData(): ASN1BitString {
    return publicKey
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(algorithm, publicKey)
    }

}