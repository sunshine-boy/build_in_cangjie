// CertRepMessage.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.CertRepMessage
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject

class CertRepMessage {

    static public func getInstance(o: Any): CertRepMessage {
    if (o instanceof CertRepMessage)        {
            return (CertRepMessage) {
        o
    }
    if (o != null)        {
            return new CertRepMessage(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getCaPubs(): Array<CMPCertificate> {
    if (caPubs == null) {
        return null
    }
    let results: Array<CMPCertificate> = Array<CMPCertificate>(caPubs.size)
    var i = 0
    while (i != results.size) {
        results[i] = CMPCertificate.getInstance(caPubs.getObjectAt(i))
        i++
    }
    return results
    }

    public func getResponse(): Array<CertResponse> {
    let results: Array<CertResponse> = Array<CertResponse>(response.size)
    var i = 0
    while (i != results.size) {
        results[i] = CertResponse.getInstance(response.getObjectAt(i))
        i++
    }
    return results
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    if (caPubs != null)        {
            v.append(new DERTaggedObject(true, 1, caPubs)) {
    }
    v.append(response)
    return DERSequence(v)
    }

}