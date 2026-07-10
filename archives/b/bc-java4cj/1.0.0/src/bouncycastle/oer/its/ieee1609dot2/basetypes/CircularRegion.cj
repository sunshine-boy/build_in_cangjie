// CircularRegion.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.CircularRegion
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ItsUtils

class CircularRegion {

    static public func getInstance(o: Any): CircularRegion {
    if (o instanceof CircularRegion)        {
            return (CircularRegion) {
        o
    }
    if (o != null)        {
            return new CircularRegion(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getCenter(): TwoDLocation {
    return center
    }

    public func getRadius(): UINT16 {
    return radius
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(center, radius)
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setCenter(center: TwoDLocation): Builder {
    this.center = center
    return this
    }

    public func setRadius(radius: UINT16): Builder {
    this.radius = radius
    return this
    }

    public func createCircularRegion(): CircularRegion {
    return CircularRegion(center, radius)
    }

}