// PolicyMappings.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.PolicyMappings
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class PolicyMappings {

    static public func getInstance(obj: Any): PolicyMappings {
    if (obj instanceof PolicyMappings)        {
            return (PolicyMappings) {
        obj
    }
    if (obj != null)        {
            return new PolicyMappings(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return seq
    }

}