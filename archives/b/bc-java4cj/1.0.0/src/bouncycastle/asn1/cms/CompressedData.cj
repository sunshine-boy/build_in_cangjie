// CompressedData.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.CompressedData
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier

class CompressedData {

    static public func getInstance(ato: ASN1TaggedObject, isExplicit: Bool): CompressedData {
    return getInstance(ASN1Sequence.getInstance(ato, isExplicit))
    }

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getCompressionAlgorithmIdentifier(): AlgorithmIdentifier {
    return compressionAlgorithm
    }

    public func getEncapContentInfo(): ContentInfo {
    return encapContentInfo
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(version)
    v.append(compressionAlgorithm)
    v.append(encapContentInfo)
    return BERSequence(v)
    }

}