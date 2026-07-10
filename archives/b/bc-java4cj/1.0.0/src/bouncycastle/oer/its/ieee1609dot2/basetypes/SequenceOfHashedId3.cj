// SequenceOfHashedId3.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.SequenceOfHashedId3
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class SequenceOfHashedId3 {

    static public func builder(): Builder {
    return Builder()
    }

    static public func getInstance(o: Any): SequenceOfHashedId3 {
    if (o instanceof SequenceOfHashedId3)        {
            return (SequenceOfHashedId3) {
        o
    }
    if (o != null)        {
            return new SequenceOfHashedId3(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getHashedId3s(): HashedId3 {
    return hashedId3s
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(hashedId3s.toArray(new ASN1Encodable[0]))
    }

    public func addHashId3(items: HashedId3...): Builder {
    this.items.appendAll([items])
    return this
    }

    public func build(): SequenceOfHashedId3 {
    return SequenceOfHashedId3(items)
    }

}