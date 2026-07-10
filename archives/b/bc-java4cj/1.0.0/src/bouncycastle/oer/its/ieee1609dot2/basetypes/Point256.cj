// Point256.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.Point256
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

class Point256 {

    static public func getInstance(object: Any): Point256 {
    if (object instanceof Point256)        {
            return (Point256) {
        object
    }
    if (object != null)        {
            return new Point256(ASN1Sequence.getInstance(object)) {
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

    public func createPoint256(): Point256 {
    return Point256(x, y)
    }

}