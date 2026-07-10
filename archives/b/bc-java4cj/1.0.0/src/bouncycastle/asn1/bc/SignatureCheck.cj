// SignatureCheck.cj — 自动翻译
// 源: org.bouncycastle.asn1.bc.SignatureCheck
// 模块: bouncycastle::asn1::bc

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERTags
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::Certificate
use bouncycastle::util::Arrays

class SignatureCheck {

    static public func getInstance(o: Any): SignatureCheck {
    if (o instanceof SignatureCheck)        {
            return (SignatureCheck) {
        o
    }
    else if (o != null)        {
            return new SignatureCheck(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getSignature(): ASN1BitString {
    return new DERBitString(signatureValue.getBytes(), signatureValue.getPadBits())
    }

    public func getSignatureAlgorithm(): AlgorithmIdentifier {
    return signatureAlgorithm
    }

    public func getCertificates(): Array<Certificate> {
    if (certificates == null) {
        return null
    }
    let certs: Array<Certificate> = Array<Certificate>(certificates.size)
    var i = 0
    while (i != certs.size) {
        certs[i] = Certificate.getInstance(certificates.getObjectAt(i))
        i++
    }
    return certs
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(signatureAlgorithm)
    if (certificates != null)        {
            v.append(new DERTaggedObject(0, certificates)) {
    }
    v.append(signatureValue)
    return DERSequence(v)
    }

}