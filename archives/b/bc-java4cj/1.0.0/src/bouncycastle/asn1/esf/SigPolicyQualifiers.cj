// SigPolicyQualifiers.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.SigPolicyQualifiers
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class SigPolicyQualifiers {

    static public func getInstance(obj: Any): SigPolicyQualifiers {
    if (obj instanceof SigPolicyQualifiers)        {
            return (SigPolicyQualifiers) {
        obj
    }
    else if (obj instanceof ASN1Sequence)        {
            return new SigPolicyQualifiers(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func size(): Int64 {
    return qualifiers.size
    }

    public func getInfoAt(i: Int64): SigPolicyQualifierInfo {
    return SigPolicyQualifierInfo.getInstance(qualifiers.getObjectAt(i))
    }

    public func toASN1Primitive(): ASN1Primitive {
    return qualifiers
    }

}