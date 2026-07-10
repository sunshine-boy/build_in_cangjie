// RevRepContent.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.RevRepContent
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::crmf::CertId
use bouncycastle::asn1::x509::CertificateList
use std::collection

class RevRepContent {

    static public func getInstance(o: Any): RevRepContent {
    if (o instanceof RevRepContent)        {
            return (RevRepContent) {
        o
    }
    if (o != null)        {
            return new RevRepContent(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getStatus(): Array<PKIStatusInfo> {
    let results: Array<PKIStatusInfo> = Array<PKIStatusInfo>(status.size)
    var i = 0
    while (i != results.size) {
        results[i] = PKIStatusInfo.getInstance(status.getObjectAt(i))
        i++
    }
    return results
    }

    public func getRevCerts(): Array<CertId> {
    if (revCerts == null) {
        return null
    }
    let results: Array<CertId> = Array<CertId>(revCerts.size)
    var i = 0
    while (i != results.size) {
        results[i] = CertId.getInstance(revCerts.getObjectAt(i))
        i++
    }
    return results
    }

    public func getCrls(): Array<CertificateList> {
    if (crls == null) {
        return null
    }
    let results: Array<CertificateList> = Array<CertificateList>(crls.size)
    var i = 0
    while (i != results.size) {
        results[i] = CertificateList.getInstance(crls.getObjectAt(i))
        i++
    }
    return results
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(status)
    addOptional(v, 0, revCerts)
    addOptional(v, 1, crls)
    return DERSequence(v)
    }

    public func addOptional(v: ASN1EncodableVector, tagNo: Int64, obj: ASN1Encodable) {
    if (obj != null)        {
            v.append(new DERTaggedObject(true, tagNo, obj)) {
    }
    }

}