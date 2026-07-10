// SequenceOfUint8.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.SequenceOfUint8
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class SequenceOfUint8 {

    static public func builder(): Builder {
    return Builder()
    }

    static public func getInstance(o: Any): SequenceOfUint8 {
    if (o instanceof SequenceOfUint8)        {
            return (SequenceOfUint8) {
        o
    }
    if (o != null)        {
            return new SequenceOfUint8(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getUint8s(): UINT8 {
    return uint8s
    }

    public func toASN1Primitive(): ASN1Primitive {
    let vector: ASN1EncodableVector = ASN1EncodableVector()
    for (uint8 in uint8s) {
        vector.append(uint8.toASN1Primitive())
    }
    return DERSequence(vector)
    }

    public func addHashId3(items: UINT8...): Builder {
    this.items.appendAll([items])
    return this
    }

    public func build(): SequenceOfUint8 {
    return SequenceOfUint8(items)
    }

}