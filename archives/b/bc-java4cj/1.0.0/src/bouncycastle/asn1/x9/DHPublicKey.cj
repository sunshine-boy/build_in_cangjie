// DHPublicKey.cj — 自动翻译
// 源: org.bouncycastle.asn1.x9.DHPublicKey
// 模块: bouncycastle::asn1::x9

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use std::math

class DHPublicKey {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): DHPublicKey {
    return getInstance(ASN1Integer.getInstance(obj, explicit))
    }

    public func getY(): BigInt {
    return this.y.getPositiveValue()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return this.y
    }

}