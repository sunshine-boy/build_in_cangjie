// ThreeDLocation.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.ThreeDLocation
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class ThreeDLocation {

    static public func getInstance(o: Any): ThreeDLocation {
    if (o instanceof ThreeDLocation)        {
            return (ThreeDLocation) {
        o
    }
    if (o != null)        {
            return new ThreeDLocation(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(new ASN1Encodable[]{latitude, longitude, elevation}
    )
    }

    public func getLatitude(): Latitude {
    return latitude
    }

    public func getLongitude(): Longitude {
    return longitude
    }

    public func getElevation(): Elevation {
    return elevation
    }

    public func setLatitude(latitude: Latitude): Builder {
    this.latitude = latitude
    return this
    }

    public func setLongitude(longitude: Longitude): Builder {
    this.longitude = longitude
    return this
    }

    public func setElevation(elevation: Elevation): Builder {
    this.elevation = elevation
    return this
    }

    public func createThreeDLocation(): ThreeDLocation {
    return ThreeDLocation(latitude, longitude, elevation)
    }

}