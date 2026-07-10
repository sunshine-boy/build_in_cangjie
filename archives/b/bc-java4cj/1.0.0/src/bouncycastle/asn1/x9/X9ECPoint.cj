// X9ECPoint.cj — 自动翻译
// 源: org.bouncycastle.asn1.x9.X9ECPoint
// 模块: bouncycastle::asn1::x9

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DEROctetString
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Arrays

class X9ECPoint {

    public func getPointEncoding(): Array<Int8> {
    return Arrays.clone(encoding.getOctets())
    }

    public func getPoint(): ECPoint {
    if (p == null)        {
            p = c.decodePoint(encoding.getOctets()).normalize() {
    }
    return p
    }

    public func isPointCompressed(): Bool {
    let octets: Array<Int8> = encoding.getOctets()
    return octets != null && octets.size > 0 && (octets[0] == 2 || octets[0] == 3)
    }

    public func toASN1Primitive(): ASN1Primitive {
    return encoding
    }

}