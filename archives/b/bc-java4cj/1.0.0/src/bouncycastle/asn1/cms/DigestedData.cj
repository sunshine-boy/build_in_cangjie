// DigestedData.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.DigestedData
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERSequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Arrays

class DigestedData {

    static public func getInstance(ato: ASN1TaggedObject, isExplicit: Bool): DigestedData {
    return getInstance(ASN1Sequence.getInstance(ato, isExplicit))
    }

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getDigestAlgorithm(): AlgorithmIdentifier {
    return digestAlgorithm
    }

    public func getEncapContentInfo(): ContentInfo {
    return encapContentInfo
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    v.append(version)
    v.append(digestAlgorithm)
    v.append(encapContentInfo)
    v.append(digest)
    return BERSequence(v)
    }

    public func getDigest(): Array<Int8> {
    return Arrays.clone(digest.getOctets())
    }

}