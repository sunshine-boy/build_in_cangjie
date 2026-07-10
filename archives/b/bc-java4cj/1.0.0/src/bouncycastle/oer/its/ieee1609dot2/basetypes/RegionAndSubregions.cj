// RegionAndSubregions.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.RegionAndSubregions
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ItsUtils

class RegionAndSubregions {

    public func getRegion(): UINT8 {
    return region
    }

    public func getSubregions(): SequenceOfUint16 {
    return subregions
    }

    static public func getInstance(o: Any): RegionAndSubregions {
    if (o instanceof RegionAndSubregions)        {
            return (RegionAndSubregions) {
        o
    }
    if (o != null)        {
            return new RegionAndSubregions(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(region, subregions)
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setRegion(region: UINT8): Builder {
    this.region = region
    return this
    }

    public func setSubregions(subRegions: SequenceOfUint16): Builder {
    this.subRegions = subRegions
    return this
    }

    public func createRegionAndSubregions(): RegionAndSubregions {
    return RegionAndSubregions(region, subRegions)
    }

}