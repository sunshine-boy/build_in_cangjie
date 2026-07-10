// CompleteRevocationRefs.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.CompleteRevocationRefs
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class CompleteRevocationRefs {

    static public func getInstance(obj: Any): CompleteRevocationRefs {
    if (obj instanceof CompleteRevocationRefs)        {
            return (CompleteRevocationRefs) {
        obj
    }
    else if (obj != null)        {
            return new CompleteRevocationRefs(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getCrlOcspRefs(): Array<CrlOcspRef> {
    let result: Array<CrlOcspRef> = Array<CrlOcspRef>(this.crlOcspRefs.size)
    for (idx in 0..result.size) {
        result[idx] = CrlOcspRef.getInstance(this.crlOcspRefs                .getObjectAt(idx))
    }
    return result
    }

    public func toASN1Primitive(): ASN1Primitive {
    return this.crlOcspRefs
    }

}