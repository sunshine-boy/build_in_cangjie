// RevRepContentBuilder.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.RevRepContentBuilder
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::crmf::CertId
use bouncycastle::asn1::x509::CertificateList

class RevRepContentBuilder {

    public func add(status: PKIStatusInfo): RevRepContentBuilder {
    this.status.append(status)
    return this
    }

    public func addCrl(crl: CertificateList): RevRepContentBuilder {
    this.crls.append(crl)
    return this
    }

    public func build(): RevRepContent {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(new DERSequence(status))
    if (revCerts.size != 0)        {
            v.append(new DERTaggedObject(true, 0, new DERSequence(revCerts))) {
    }
    if (crls.size != 0)        {
            v.append(new DERTaggedObject(true, 1, new DERSequence(crls))) {
    }
    return RevRepContent.getInstance(new DERSequence(v))
    }

}