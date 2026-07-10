// PolygonalRegion.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.PolygonalRegion
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ItsUtils
use std::collection

class PolygonalRegion {

    static public func getInstance(o: Any): PolygonalRegion {
    if (o instanceof PolygonalRegion)        {
            return (PolygonalRegion) {
        o
    }
    else if (o != null)        {
            return new PolygonalRegion(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getTwoDLocations(): TwoDLocation {
    return twoDLocations
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(twoDLocations)
    }

    public func setLocations(locations: TwoDLocation): Builder {
    this.locations = locations
    return this
    }

    public func createPolygonalRegion(): PolygonalRegion {
    return PolygonalRegion(locations)
    }

}