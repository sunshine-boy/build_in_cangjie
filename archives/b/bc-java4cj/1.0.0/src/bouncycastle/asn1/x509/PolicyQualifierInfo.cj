// PolicyQualifierInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.PolicyQualifierInfo
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERIA5String
use bouncycastle::asn1::DERSequence

class PolicyQualifierInfo {

    static public func getInstance(obj: Any): PolicyQualifierInfo {
    if (obj instanceof PolicyQualifierInfo)        {
            return (PolicyQualifierInfo) {
        obj
    }
    else if (obj != null)        {
            return new PolicyQualifierInfo(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getPolicyQualifierId(): ASN1ObjectIdentifier {
    return policyQualifierId
    }

    public func getQualifier(): ASN1Encodable {
    return qualifier
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(policyQualifierId, qualifier)
    }

    public func toString(): String {
    return "PolicyQualifierInfo[" + policyQualifierId + ", " + qualifier + "]"
    }

}