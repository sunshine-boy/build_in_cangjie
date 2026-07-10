// CountryAndSubregions.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.CountryAndSubregions
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class CountryAndSubregions {

    static public func getInstance(o: Any): CountryAndSubregions {
    if (o instanceof CountryAndSubregions)        {
            return (CountryAndSubregions) {
        o
    }
    if (o != null)        {
            return new CountryAndSubregions(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getCountry(): CountryOnly {
    return country
    }

    public func getRegionAndSubregions(): SequenceOfRegionAndSubregions {
    return regionAndSubregions
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(country, regionAndSubregions)
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setCountry(country: CountryOnly): Builder {
    this.country = country
    return this
    }

    public func setRegionAndSubregions(regionAndSubregions: SequenceOfRegionAndSubregions): Builder {
    this.regionAndSubregions = regionAndSubregions
    return this
    }

    public func createCountryAndSubregions(): CountryAndSubregions {
    return CountryAndSubregions(country, regionAndSubregions)
    }

}