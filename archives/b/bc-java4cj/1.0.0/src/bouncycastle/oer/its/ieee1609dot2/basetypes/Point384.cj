// Point384.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.Point384
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::util::BigIntegers
use std::math

class Point384 {

    static public func getInstance(o: Any): Point384 {
    if (o instanceof Point384)        {
            return (Point384) {
        o
    }
    if (o != null)        {
            return new Point384(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getX(): ASN1OctetString {
    return x
    }

    public func getY(): ASN1OctetString {
    return y
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(x, y)
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setX(x: ASN1OctetString): Builder {
    this.x = x
    return this
    }

    public func setY(y: ASN1OctetString): Builder {
    this.y = y
    return this
    }

    public func createPoint384(): Point384 {
    return Point384(x, y)
    }

}