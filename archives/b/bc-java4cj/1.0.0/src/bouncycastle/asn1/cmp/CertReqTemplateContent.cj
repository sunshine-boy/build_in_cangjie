// CertReqTemplateContent.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.CertReqTemplateContent
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::crmf::CertTemplate

class CertReqTemplateContent {

    static public func getInstance(o: Any): CertReqTemplateContent {
    if (o instanceof CertReqTemplateContent)        {
            return (CertReqTemplateContent) {
        o
    }
    else if (o != null)        {
            return new CertReqTemplateContent(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getCertTemplate(): CertTemplate {
    return certTemplate
    }

    public func getKeySpec(): ASN1Sequence {
    return keySpec
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(certTemplate)
    if (keySpec != null)        {
            v.add(keySpec) {
    }
    return DERSequence(v)
    }

}