// RelatedCertificate.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.RelatedCertificate
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class RelatedCertificate {

    static public func getInstance(obj: Any): RelatedCertificate {
    if (obj instanceof RelatedCertificate)        {
            return (RelatedCertificate) {
        obj
    }
    if (obj != null)        {
            return new RelatedCertificate(ASN1Sequence.getInstance(obj)) {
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
    return DERSequence(hashAlgorithm, hashValue)
    }

}