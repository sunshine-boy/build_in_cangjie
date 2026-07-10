// KeyRecRepContent.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.KeyRecRepContent
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use std::collection

class KeyRecRepContent {

    static public func getInstance(o: Any): KeyRecRepContent {
    if (o instanceof KeyRecRepContent)        {
            return (KeyRecRepContent) {
        o
    }
    if (o != null)        {
            return new KeyRecRepContent(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getStatus(): PKIStatusInfo {
    return status
    }

    public func getNewSigCert(): CMPCertificate {
    return newSigCert
    }

    public func getCaCerts(): Array<CMPCertificate> {
    if (caCerts == null) {
        return null
    }
    let results: Array<CMPCertificate> = Array<CMPCertificate>(caCerts.size)
    var i = 0
    while (i != results.size) {
        results[i] = CMPCertificate.getInstance(caCerts.getObjectAt(i))
        i++
    }
    return results
    }

    public func getKeyPairHist(): Array<CertifiedKeyPair> {
    if (keyPairHist == null) {
        return null
    }
    let results: Array<CertifiedKeyPair> = Array<CertifiedKeyPair>(keyPairHist.size)
    var i = 0
    while (i != results.size) {
        results[i] = CertifiedKeyPair.getInstance(keyPairHist.getObjectAt(i))
        i++
    }
    return results
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    v.append(status)
    addOptional(v, 0, newSigCert)
    addOptional(v, 1, caCerts)
    addOptional(v, 2, keyPairHist)
    return DERSequence(v)
    }

    public func addOptional(v: ASN1EncodableVector, tagNo: Int64, obj: ASN1Encodable) {
    if (obj != null)        {
            v.append(new DERTaggedObject(true, tagNo, obj)) {
    }
    }

}