// Signature.cj — 自动翻译
// 源: org.bouncycastle.asn1.ocsp.Signature
// 模块: bouncycastle::asn1::ocsp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier

class Signature {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): Signature {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getSignatureAlgorithm(): AlgorithmIdentifier {
    return signatureAlgorithm
    }

    public func getSignature(): DERBitString {
    return signature
    }

    public func getCerts(): ASN1Sequence {
    return certs
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(signatureAlgorithm)
    v.append(signature)
    if (certs != null)        {
            v.append(new DERTaggedObject(true, 0, certs)) {
    }
    return DERSequence(v)
    }

}