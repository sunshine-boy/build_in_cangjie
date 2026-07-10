// SubjectAltPublicKeyInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.SubjectAltPublicKeyInfo
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence

class SubjectAltPublicKeyInfo {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): SubjectAltPublicKeyInfo {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    static public func fromExtensions(extensions: Extensions): SubjectAltPublicKeyInfo {
    return getInstance(Extensions.getExtensionParsedValue(extensions, Extension.subjectAltPublicKeyInfo))
    }

    public func getAlgorithm(): AlgorithmIdentifier {
    return algorithm
    }

    public func getSubjectAltPublicKey(): ASN1BitString {
    return subjectAltPublicKey
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(algorithm, subjectAltPublicKey)
    }

}