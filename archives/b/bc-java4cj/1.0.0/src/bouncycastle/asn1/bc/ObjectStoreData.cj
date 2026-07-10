// ObjectStoreData.cj — 自动翻译
// 源: org.bouncycastle.asn1.bc.ObjectStoreData
// 模块: bouncycastle::asn1::bc

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::DERGeneralizedTime
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERUTF8String
use bouncycastle::asn1::x509::AlgorithmIdentifier
use std::collection
use std::math

class ObjectStoreData {

    static public func getInstance(o: Any): ObjectStoreData {
    if (o instanceof ObjectStoreData)        {
            return (ObjectStoreData) {
        o
    }
    else if (o != null)        {
            return new ObjectStoreData(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getComment(): String {
    return comment
    }

    public func getCreationDate(): ASN1GeneralizedTime {
    return creationDate
    }

    public func getIntegrityAlgorithm(): AlgorithmIdentifier {
    return integrityAlgorithm
    }

    public func getLastModifiedDate(): ASN1GeneralizedTime {
    return lastModifiedDate
    }

    public func getObjectDataSequence(): ObjectDataSequence {
    return objectDataSequence
    }

    public func getVersion(): BigInt {
    return version
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(6)
    v.append(new ASN1Integer(version))
    v.append(integrityAlgorithm)
    v.append(creationDate)
    v.append(lastModifiedDate)
    v.append(objectDataSequence)
    if (comment != null)        {
            v.append(new DERUTF8String(comment)) {
    }
    return DERSequence(v)
    }

}