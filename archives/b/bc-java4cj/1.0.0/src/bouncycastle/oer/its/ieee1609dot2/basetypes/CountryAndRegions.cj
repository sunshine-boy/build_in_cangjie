// CountryAndRegions.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.CountryAndRegions
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ItsUtils

class CountryAndRegions {

    static public func getInstance(object: Any): CountryAndRegions {
    if (object instanceof CountryAndRegions)        {
            return (CountryAndRegions) {
        object
    }
    if (object != null)        {
            return new CountryAndRegions(ASN1Sequence.getInstance(object)) {
    }
    return null
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(countryOnly, regions)
    }

    public func getCountryOnly(): CountryOnly {
    return countryOnly
    }

    public func getRegions(): SequenceOfUint8 {
    return regions
    }

    public func setCountryOnly(countryOnly: CountryOnly): Builder {
    this.countryOnly = countryOnly
    return this
    }

    public func setRegions(regionList: SequenceOfUint8): Builder {
    this.regionList = regionList
    return this
    }

    public func createCountryAndRegions(): CountryAndRegions {
    return CountryAndRegions(countryOnly, regionList)
    }

}