// TwoDLocation.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.TwoDLocation
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class TwoDLocation {

    static public func getInstance(o: Any): TwoDLocation {
    if (o instanceof TwoDLocation)        {
            return (TwoDLocation) {
        o
    }
    if (o != null)        {
            return new TwoDLocation(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(latitude, longitude)
    }

    public func getLatitude(): Latitude {
    return latitude
    }

    public func getLongitude(): Longitude {
    return longitude
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setLatitude(latitude: Latitude): Builder {
    this.latitude = latitude
    return this
    }

    public func setLongitude(longitude: Longitude): Builder {
    this.longitude = longitude
    return this
    }

    public func createTwoDLocation(): TwoDLocation {
    return TwoDLocation(latitude, longitude)
    }

}