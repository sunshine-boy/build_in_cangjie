// PublishTrustAnchors.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.PublishTrustAnchors
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Arrays
use std::math

class PublishTrustAnchors {

    static public func getInstance(o: Any): PublishTrustAnchors {
    if (o instanceof PublishTrustAnchors)        {
            return (PublishTrustAnchors) {
        o
    }
    if (o != null)        {
            return new PublishTrustAnchors(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getSeqNumber(): BigInt {
    return seqNumber.getValue()
    }

    public func getHashAlgorithm(): AlgorithmIdentifier {
    return hashAlgorithm
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(seqNumber)
    v.append(hashAlgorithm)
    v.append(anchorHashes)
    return DERSequence(v)
    }

}