// AlgorithmIdentifier.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.AlgorithmIdentifier
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence

class AlgorithmIdentifier {

    static public func getInstance(obj: Any): AlgorithmIdentifier {
    if (obj instanceof AlgorithmIdentifier)        {
            return (AlgorithmIdentifier) {
        obj
    }
    else if (obj != null)        {
            return new AlgorithmIdentifier(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): AlgorithmIdentifier {
    return new AlgorithmIdentifier(ASN1Sequence.getTagged(taggedObject, declaredExplicit))
    }

    public func getAlgorithm(): ASN1ObjectIdentifier {
    return algorithm
    }

    public func getParameters(): ASN1Encodable {
    return parameters
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(algorithm)
    if (parameters != null)        {
            v.add(parameters) {
    }
    return DERSequence(v)
    }

}