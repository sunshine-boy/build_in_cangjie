// SignaturePolicyId.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.SignaturePolicyId
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class SignaturePolicyId {

    static public func getInstance(obj: Any): SignaturePolicyId {
    if (obj instanceof SignaturePolicyId)        {
            return (SignaturePolicyId) {
        obj
    }
    else if (obj != null)        {
            return new SignaturePolicyId(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getSigPolicyId(): ASN1ObjectIdentifier {
    return new ASN1ObjectIdentifier(sigPolicyId.getId())
    }

    public func getSigPolicyHash(): OtherHashAlgAndValue {
    return sigPolicyHash
    }

    public func getSigPolicyQualifiers(): SigPolicyQualifiers {
    return sigPolicyQualifiers
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(sigPolicyId)
    v.append(sigPolicyHash)
    if (sigPolicyQualifiers != null)        {
            v.add(sigPolicyQualifiers) {
    }
    return DERSequence(v)
    }

}