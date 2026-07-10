// SequenceOfHashedId8.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.SequenceOfHashedId8
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class SequenceOfHashedId8 {

    static public func builder(): Builder {
    return Builder()
    }

    static public func getInstance(o: Any): SequenceOfHashedId8 {
    if (o instanceof SequenceOfHashedId8)        {
            return (SequenceOfHashedId8) {
        o
    }
    if (o != null)        {
            return new SequenceOfHashedId8(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getHashedId8s(): HashedId8 {
    return hashedId8s
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(hashedId8s.toArray(new ASN1Encodable[0]))
    }

    public func addHashId8(items: HashedId8...): Builder {
    this.items.appendAll([items])
    return this
    }

    public func build(): SequenceOfHashedId8 {
    return SequenceOfHashedId8(items)
    }

}