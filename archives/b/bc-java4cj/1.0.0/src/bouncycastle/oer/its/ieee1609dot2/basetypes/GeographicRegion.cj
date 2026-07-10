// GeographicRegion.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.GeographicRegion
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject

class GeographicRegion {

    static public func circularRegion(region: CircularRegion): GeographicRegion {
    return GeographicRegion(circularRegion, region)
    }

    static public func rectangularRegion(region: SequenceOfRectangularRegion): GeographicRegion {
    return GeographicRegion(rectangularRegion, region)
    }

    static public func polygonalRegion(region: PolygonalRegion): GeographicRegion {
    return GeographicRegion(polygonalRegion, region)
    }

    static public func identifiedRegion(region: SequenceOfIdentifiedRegion): GeographicRegion {
    return GeographicRegion(identifiedRegion, region)
    }

    static public func getInstance(o: Any): GeographicRegion {
    if (o instanceof GeographicRegion)        {
            return (GeographicRegion) {
        o
    }
    if (o != null)        {
            return new GeographicRegion(ASN1TaggedObject.getContextInstance(o)) {
    }
    return null
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getGeographicRegion(): ASN1Encodable {
    return geographicRegion
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, geographicRegion)
    }

}