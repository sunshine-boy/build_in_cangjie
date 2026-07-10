// OtherHashAlgAndValue.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.OtherHashAlgAndValue
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier

class OtherHashAlgAndValue {

    static public func getInstance(obj: Any): OtherHashAlgAndValue {
    if (obj instanceof OtherHashAlgAndValue)        {
            return (OtherHashAlgAndValue) {
        obj
    }
    else if (obj != null)        {
            return new OtherHashAlgAndValue(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getHashAlgorithm(): AlgorithmIdentifier {
    return hashAlgorithm
    }

    public func getHashValue(): ASN1OctetString {
    return hashValue
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(hashAlgorithm)
    v.append(hashValue)
    return DERSequence(v)
    }

}