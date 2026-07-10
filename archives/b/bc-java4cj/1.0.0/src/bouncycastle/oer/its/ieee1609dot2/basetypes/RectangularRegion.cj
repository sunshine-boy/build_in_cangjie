// RectangularRegion.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.RectangularRegion
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class RectangularRegion {

    static public func getInstance(o: Any): RectangularRegion {
    if (o instanceof RectangularRegion)        {
            return (RectangularRegion) {
        o
    }
    if (o != null)        {
            return new RectangularRegion(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getNorthWest(): TwoDLocation {
    return northWest
    }

    public func getSouthEast(): TwoDLocation {
    return southEast
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(northWest, southEast)
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setNorthWest(northWest: TwoDLocation): Builder {
    this.northWest = northWest
    return this
    }

    public func setSouthEast(southEast: TwoDLocation): Builder {
    this.southEast = southEast
    return this
    }

    public func createRectangularRegion(): RectangularRegion {
    return RectangularRegion(northWest, southEast)
    }

}