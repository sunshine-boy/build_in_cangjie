// IdentifiedRegion.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.IdentifiedRegion
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject

class IdentifiedRegion {

    static public func countryOnly(only: CountryOnly): IdentifiedRegion {
    return IdentifiedRegion(countryOnly, only)
    }

    static public func countryAndRegions(value: CountryAndRegions): IdentifiedRegion {
    return IdentifiedRegion(countryAndRegions, value)
    }

    static public func countryAndSubregions(countryAndSubregions: CountryAndSubregions): IdentifiedRegion {
    return IdentifiedRegion(IdentifiedRegion.countryAndSubregions, countryAndSubregions)
    }

    static public func getInstance(o: Any): IdentifiedRegion {
    if (o instanceof IdentifiedRegion)        {
            return (IdentifiedRegion) {
        o
    }
    if (o != null)        {
            return new IdentifiedRegion(ASN1TaggedObject.getContextInstance(o)) {
    }
    return null
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getIdentifiedRegion(): ASN1Encodable {
    return identifiedRegion
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, identifiedRegion)
    }

}