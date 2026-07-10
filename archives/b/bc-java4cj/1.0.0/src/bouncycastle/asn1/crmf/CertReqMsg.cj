// CertReqMsg.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.CertReqMsg
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use std::collection

class CertReqMsg {

    static public func getInstance(o: Any): CertReqMsg {
    if (o instanceof CertReqMsg)        {
            return (CertReqMsg) {
        o
    }
    else if (o != null)        {
            return new CertReqMsg(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getCertReq(): CertRequest {
    return certReq
    }

    public func getPop(): ProofOfPossession {
    return pop
    }

    public func getPopo(): ProofOfPossession {
    return pop
    }

    public func getRegInfo(): Array<AttributeTypeAndValue> {
    if (regInfo == null) {
        return null
    }
    let results: Array<AttributeTypeAndValue> = Array<AttributeTypeAndValue>(regInfo.size)
    var i = 0
    while (i != results.size) {
        results[i] = AttributeTypeAndValue.getInstance(regInfo.getObjectAt(i))
        i++
    }
    return results
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(certReq)
    addOptional(v, pop)
    addOptional(v, regInfo)
    return DERSequence(v)
    }

    public func addOptional(v: ASN1EncodableVector, obj: ASN1Encodable) {
    if (obj != null)        {
            v.add(obj) {
    }
    }

}