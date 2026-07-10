// PolicyConstraints.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.PolicyConstraints
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use std::math

class PolicyConstraints {

    static public func getInstance(obj: Any): PolicyConstraints {
    if (obj instanceof PolicyConstraints)        {
            return (PolicyConstraints) {
        obj
    }
    if (obj != null)        {
            return new PolicyConstraints(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    static public func fromExtensions(extensions: Extensions): PolicyConstraints {
    return getInstance(Extensions.getExtensionParsedValue(extensions, Extension.policyConstraints))
    }

    public func getRequireExplicitPolicyMapping(): BigInt {
    return requireExplicitPolicyMapping
    }

    public func getInhibitPolicyMapping(): BigInt {
    return inhibitPolicyMapping
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    if (requireExplicitPolicyMapping != null)        {
            v.append(new DERTaggedObject(false,0, new ASN1Integer(requireExplicitPolicyMapping))) {
    }
    if (inhibitPolicyMapping != null)        {
            v.append(new DERTaggedObject(false, 1, new ASN1Integer(inhibitPolicyMapping))) {
    }
    return DERSequence(v)
    }

}