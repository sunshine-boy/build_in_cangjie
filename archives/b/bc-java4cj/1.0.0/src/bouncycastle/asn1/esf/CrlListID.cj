// CrlListID.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.CrlListID
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class CrlListID {

    static public func getInstance(obj: Any): CrlListID {
    if (obj instanceof CrlListID)        {
            return (CrlListID) {
        obj
    }
    else if (obj != null)        {
            return new CrlListID(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getCrls(): Array<CrlValidatedID> {
    let result: Array<CrlValidatedID> = Array<CrlValidatedID>(this.crls.size)
    for (idx in 0..result.size) {
        result[idx] = CrlValidatedID                .getInstance(this.crls.getObjectAt(idx))
    }
    return result
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(this.crls)
    }

}