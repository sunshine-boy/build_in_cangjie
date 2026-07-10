// RevDetails.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.RevDetails
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::crmf::CertTemplate
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::X509Extensions

class RevDetails {

    static public func getInstance(o: Any): RevDetails {
    if (o instanceof RevDetails)        {
            return (RevDetails) {
        o
    }
    if (o != null)        {
            return new RevDetails(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getCertDetails(): CertTemplate {
    return certDetails
    }

    public func getCrlEntryDetails(): Extensions {
    return crlEntryDetails
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(certDetails)
    if (crlEntryDetails != null)        {
            v.add(crlEntryDetails) {
    }
    return DERSequence(v)
    }

}