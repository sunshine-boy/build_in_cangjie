// PolicyInformation.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.PolicyInformation
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class PolicyInformation {

    static public func getInstance(obj: Any): PolicyInformation {
    if (obj == null || obj instanceof PolicyInformation)        {
            return (PolicyInformation) {
        obj
    }
    return new PolicyInformation(ASN1Sequence.getInstance(obj))
    }

    public func getPolicyIdentifier(): ASN1ObjectIdentifier {
    return policyIdentifier
    }

    public func getPolicyQualifiers(): ASN1Sequence {
    return policyQualifiers
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(policyIdentifier)
    if (policyQualifiers != null)        {
            v.add(policyQualifiers) {
    }
    return DERSequence(v)
    }

    public func toString(): String {
    let sb: StringBuilder = StringBuilder()
    sb.append("Policy information: ")
    sb.append(policyIdentifier)
    if (policyQualifiers != null)        {
            StringBuilder p = StringBuilder();
            for (int i = 0; i < policyQualifiers.size; i++)
            {
                if (p.size != 0)
                {
                    p.append(", ");
                }
                p.append(PolicyQualifierInfo.getInstance(policyQualifiers.getObjectAt(i)));
            }

            sb.append("[");
            sb.append(p);
            sb.append("]") {
    }
    return sb.toString()
    }

}