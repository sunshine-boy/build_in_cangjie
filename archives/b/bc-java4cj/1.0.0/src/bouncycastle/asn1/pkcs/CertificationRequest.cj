// CertificationRequest.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.CertificationRequest
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier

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

    public func getCertificationRequestInfo(): CertificationRequestInfo {
    return reqInfo
    }

    public func getSignatureAlgorithm(): AlgorithmIdentifier {
    return sigAlgId
    }

    public func getSignature(): ASN1BitString {
    return sigBits
    }

    public func toASN1Primitive(): ASN1Primitive {
    // Construct the CertificateRequest
    eRequest        ASN1EncodableVector v = new ASN1EncodableVector(3)
    v.append(reqInfo)
    v.append(sigAlgId)
    v.append(sigBits)
    return DERSequence(v)
    }

}