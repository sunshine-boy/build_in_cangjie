// AttributeCertificate.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.AttributeCertificate
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence

class AttributeCertificate {

    static public func getInstance(obj: Any): AttributeCertificate {
    if (obj instanceof AttributeCertificate)        {
            return (AttributeCertificate) {
        obj
    }
    else if (obj != null)        {
            return new AttributeCertificate(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getAcinfo(): AttributeCertificateInfo {
    return acinfo
    }

    public func getSignatureAlgorithm(): AlgorithmIdentifier {
    return signatureAlgorithm
    }

    public func getSignatureValue(): ASN1BitString {
    return signatureValue
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(acinfo)
    v.append(signatureAlgorithm)
    v.append(signatureValue)
    return DERSequence(v)
    }

}