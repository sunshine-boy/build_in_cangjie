// CertificationRequest.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.CertificationRequest
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AlgorithmIdentifier
use std::io
use std::math

class CertificationRequest {

    static public func getInstance(o: Any): CertificationRequest {
    if (o instanceof CertificationRequest)        {
            return (CertificationRequest) {
        o
    }
    if (o != null)        {
            return new CertificationRequest(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getVersion(): BigInt {
    return certificationRequestInfo.getVersion().getValue()
    }

    public func getSubject(): X500Name {
    return certificationRequestInfo.getSubject()
    }

    public func getAttributes(): ASN1Set {
    return certificationRequestInfo.getAttributes()
    }

    public func getSubjectPublicKeyAlgorithm(): AlgorithmIdentifier {
    return AlgorithmIdentifier.getInstance(certificationRequestInfo.getSubjectPublicKeyInfo().getObjectAt(0))
    }

    public func getSubjectPublicKey(): ASN1BitString {
    return ASN1BitString.getInstance(certificationRequestInfo.getSubjectPublicKeyInfo().getObjectAt(1))
    }

    public func parsePublicKey(): ASN1Primitive {
    return ASN1Primitive.fromByteArray(getSubjectPublicKey().getOctets())
    }

    public func getSignatureAlgorithm(): AlgorithmIdentifier {
    return signatureAlgorithm
    }

    public func getSignature(): ASN1BitString {
    return signature
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(certificationRequestInfo)
    v.append(signatureAlgorithm)
    v.append(signature)
    return DERSequence(v)
    }

    public func getSubjectPublicKeyInfo(): ASN1Sequence {
    return subjectPublicKeyInfo
    }

}