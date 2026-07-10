// PKIMessage.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.PKIMessage
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use std::collection

class PKIMessage {

    static public func getInstance(o: Any): PKIMessage {
    if (o instanceof PKIMessage)        {
            return (PKIMessage) {
        o
    }
    else if (o != null)        {
            return new PKIMessage(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getHeader(): PKIHeader {
    return header
    }

    public func getBody(): PKIBody {
    return body
    }

    public func getProtection(): ASN1BitString {
    return protection
    }

    public func getExtraCerts(): Array<CMPCertificate> {
    if (extraCerts == null) {
        return null
    }
    let results: Array<CMPCertificate> = Array<CMPCertificate>(extraCerts.size)
    for (i in 0..results.size) {
        results[i] = CMPCertificate.getInstance(extraCerts.getObjectAt(i))
    }
    return results
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    v.append(header)
    v.append(body)
    addOptional(v, 0, protection)
    addOptional(v, 1, extraCerts)
    return DERSequence(v)
    }

    public func addOptional(v: ASN1EncodableVector, tagNo: Int64, obj: ASN1Encodable) {
    if (obj != null)        {
            v.append(new DERTaggedObject(true, tagNo, obj)) {
    }
    }

}