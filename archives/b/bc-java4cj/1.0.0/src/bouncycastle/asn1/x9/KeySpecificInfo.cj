// KeySpecificInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.x9.KeySpecificInfo
// 模块: bouncycastle::asn1::x9

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence

class KeySpecificInfo {

    static public func getInstance(obj: Any): KeySpecificInfo {
    if (obj instanceof KeySpecificInfo)        {
            return (KeySpecificInfo) {
        obj
    }
    else if (obj != null)        {
            return new KeySpecificInfo(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): KeySpecificInfo {
    return new KeySpecificInfo(ASN1Sequence.getTagged(taggedObject, declaredExplicit))
    }

    public func getAlgorithm(): ASN1ObjectIdentifier {
    return algorithm
    }

    public func getCounter(): ASN1OctetString {
    return counter
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(algorithm, counter)
    }

}