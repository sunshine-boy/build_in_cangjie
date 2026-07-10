// ObjectDigestInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.ObjectDigestInfo
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Enumerated
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence

class ObjectDigestInfo {

    static public func getInstance(obj: Any): ObjectDigestInfo {
    if (obj instanceof ObjectDigestInfo)        {
            return (ObjectDigestInfo) {
        obj
    }
    if (obj != null)        {
            return new ObjectDigestInfo(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getDigestedObjectType(): ASN1Enumerated {
    return digestedObjectType
    }

    public func getOtherObjectTypeID(): ASN1ObjectIdentifier {
    return otherObjectTypeID
    }

    public func getDigestAlgorithm(): AlgorithmIdentifier {
    return digestAlgorithm
    }

    public func getObjectDigest(): ASN1BitString {
    return objectDigest
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    v.append(digestedObjectType)
    if (otherObjectTypeID != null)        {
            v.add(otherObjectTypeID) {
    }
    v.append(digestAlgorithm)
    v.append(objectDigest)
    return DERSequence(v)
    }

}