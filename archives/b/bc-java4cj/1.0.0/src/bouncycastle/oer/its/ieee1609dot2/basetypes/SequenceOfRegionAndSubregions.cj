// SequenceOfRegionAndSubregions.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.SequenceOfRegionAndSubregions
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ItsUtils
use std::collection

class SequenceOfRegionAndSubregions {

    static public func getInstance(o: Any): SequenceOfRegionAndSubregions {
    if (o instanceof SequenceOfRegionAndSubregions)        {
            return (SequenceOfRegionAndSubregions) {
        o
    }
    if (o != null)        {
            return new SequenceOfRegionAndSubregions(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getRegionAndSubregions(): RegionAndSubregions {
    return regionAndSubregions
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(regionAndSubregions)
    }

}