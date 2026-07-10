// SequenceOfIdentifiedRegion.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.SequenceOfIdentifiedRegion
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ItsUtils
use std::collection

class SequenceOfIdentifiedRegion {

    static public func getInstance(o: Any): SequenceOfIdentifiedRegion {
    if (o instanceof SequenceOfIdentifiedRegion)        {
            return (SequenceOfIdentifiedRegion) {
        o
    }
    if (o != null)        {
            return new SequenceOfIdentifiedRegion(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getIdentifiedRegions(): IdentifiedRegion {
    return identifiedRegions
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(identifiedRegions)
    }

}