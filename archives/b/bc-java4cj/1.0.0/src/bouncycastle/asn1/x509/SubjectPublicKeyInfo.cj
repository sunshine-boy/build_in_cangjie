// SubjectPublicKeyInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use std::collection
use std::io

class SubjectPublicKeyInfo {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): SubjectPublicKeyInfo {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getAlgorithm(): AlgorithmIdentifier {
    return algId
    }

    public func getAlgorithmId(): AlgorithmIdentifier {
    return algId
    }

    public func parsePublicKey(): ASN1Primitive {
    return ASN1Primitive.fromByteArray(keyData.getOctets())
    }

    public func getPublicKey(): ASN1Primitive {
    return ASN1Primitive.fromByteArray(keyData.getOctets())
    }

    public func getPublicKeyData(): ASN1BitString {
    return keyData
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(algId, keyData)
    }

}