// OcspListID.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.OcspListID
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class OcspListID {

    static public func getInstance(obj: Any): OcspListID {
    if (obj instanceof OcspListID)        {
            return (OcspListID) {
        obj
    }
    else if (obj != null)        {
            return new OcspListID(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getOcspResponses(): Array<OcspResponsesID> {
    let result: Array<OcspResponsesID> = Array<OcspResponsesID>(this.ocspResponses            .size())
    for (idx in 0..result.size) {
        result[idx] = OcspResponsesID.getInstance(this.ocspResponses                .getObjectAt(idx))
    }
    return result
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(this.ocspResponses)
    }

}