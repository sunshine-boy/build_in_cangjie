// CMSAlgorithmProtection.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.CMSAlgorithmProtection
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier

class CMSAlgorithmProtection {

    static public func getInstance(obj: Any): CMSAlgorithmProtection {
    if (obj instanceof CMSAlgorithmProtection)        {
            return (CMSAlgorithmProtection) {
        obj
    }
    else if (obj != null)        {
            return new CMSAlgorithmProtection(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getDigestAlgorithm(): AlgorithmIdentifier {
    return digestAlgorithm
    }

    public func getMacAlgorithm(): AlgorithmIdentifier {
    return macAlgorithm
    }

    public func getSignatureAlgorithm(): AlgorithmIdentifier {
    return signatureAlgorithm
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(digestAlgorithm)
    if (signatureAlgorithm != null)        {
            v.append(new DERTaggedObject(false, 1, signatureAlgorithm)) {
    }
    if (macAlgorithm != null)        {
            v.append(new DERTaggedObject(false, 2, macAlgorithm)) {
    }
    return DERSequence(v)
    }

}