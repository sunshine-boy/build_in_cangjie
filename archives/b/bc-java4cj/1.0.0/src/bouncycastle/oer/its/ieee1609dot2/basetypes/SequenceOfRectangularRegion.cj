// SequenceOfRectangularRegion.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.SequenceOfRectangularRegion
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ItsUtils
use std::collection

class SequenceOfRectangularRegion {

    static public func getInstance(o: Any): SequenceOfRectangularRegion {
    if (o instanceof SequenceOfRectangularRegion)        {
            return (SequenceOfRectangularRegion) {
        o
    }
    if (o != null)        {
            return new SequenceOfRectangularRegion(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getRectangularRegions(): RectangularRegion {
    return rectangularRegions
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(rectangularRegions)
    }

}