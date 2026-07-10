// SequenceOfUint16.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.SequenceOfUint16
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class SequenceOfUint16 {

    static public func builder(): Builder {
    return Builder()
    }

    static public func getInstance(o: Any): SequenceOfUint16 {
    if (o instanceof SequenceOfUint16)        {
            return (SequenceOfUint16) {
        o
    }
    if (o != null)        {
            return new SequenceOfUint16(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getUint16s(): UINT16 {
    return uint16s
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(uint16s.toArray(new ASN1Encodable[0]))
    }

    public func addHashId3(items: UINT16...): Builder {
    this.items.appendAll([items])
    return this
    }

    public func build(): SequenceOfUint16 {
    return SequenceOfUint16(items)
    }

}