// SigPolicyQualifierInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.SigPolicyQualifierInfo
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class SigPolicyQualifierInfo {

    static public func getInstance(obj: Any): SigPolicyQualifierInfo {
    if (obj instanceof SigPolicyQualifierInfo)        {
            return (SigPolicyQualifierInfo) {
        obj
    }
    else if (obj != null)        {
            return new SigPolicyQualifierInfo(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getSigPolicyQualifierId(): ASN1ObjectIdentifier {
    return new ASN1ObjectIdentifier(sigPolicyQualifierId.getId())
    }

    public func getSigQualifier(): ASN1Encodable {
    return sigQualifier
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(sigPolicyQualifierId)
    v.append(sigQualifier)
    return DERSequence(v)
    }

}