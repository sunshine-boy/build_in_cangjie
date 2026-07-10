// CsrAttrs.cj — 自动翻译
// 源: org.bouncycastle.asn1.est.CsrAttrs
// 模块: bouncycastle::asn1::est

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence

class CsrAttrs {

    static public func getInstance(obj: Any): CsrAttrs {
    if (obj instanceof CsrAttrs)        {
            return (CsrAttrs) {
        obj
    }
    if (obj != null)        {
            return new CsrAttrs(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getAttrOrOIDs(): Array<AttrOrOID> {
    return Utils.clone(attrOrOIDs)
    }

    public func size(): Int64 {
    return attrOrOIDs.size
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(attrOrOIDs)
    }

}