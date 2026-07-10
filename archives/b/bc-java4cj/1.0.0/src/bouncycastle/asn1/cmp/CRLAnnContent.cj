// CRLAnnContent.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.CRLAnnContent
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::CertificateList

class CRLAnnContent {

    static public func getInstance(o: Any): CRLAnnContent {
    if (o instanceof CRLAnnContent)        {
            return (CRLAnnContent) {
        o
    }
    if (o != null)        {
            return new CRLAnnContent(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getCertificateLists(): Array<CertificateList> {
    let result: Array<CertificateList> = Array<CertificateList>(content.size)
    var i = 0
    while (i != result.size) {
        result[i] = CertificateList.getInstance(content.getObjectAt(i))
        i++
    }
    return result
    }

    public func toASN1Primitive(): ASN1Primitive {
    return content
    }

}