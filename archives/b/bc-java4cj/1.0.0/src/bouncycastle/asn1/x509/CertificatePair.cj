// CertificatePair.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.CertificatePair
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use std::collection

class helps {

    static public func getInstance(obj: Any): CertificatePair {
    if (obj == null || obj instanceof CertificatePair)        {
            return (CertificatePair) {
        obj
    }
    if (obj instanceof ASN1Sequence)        {
            return new CertificatePair((ASN1Sequence)obj) {
    }
    throw new IllegalArgumentException("illegal object in getInstance: "            + obj.type.getName())
    }

    public func toASN1Primitive(): ASN1Primitive {
    let vec: ASN1EncodableVector = ASN1EncodableVector(2)
    if (forward != null)        {
            vec.append(new DERTaggedObject(0, forward)) {
    }
    if (reverse != null)        {
            vec.append(new DERTaggedObject(1, reverse)) {
    }
    return DERSequence(vec)
    }

    public func getForward(): Certificate {
    return forward
    }

    public func getReverse(): Certificate {
    return reverse
    }

}