// BodyPartID.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.BodyPartID
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use std::math

class BodyPartID {

    static public func convert(value: BigInt): Int64 {
    if (value.bitLength() > 32)        {
            throw new IllegalArgumentException("id out of range") {
    }
    return value.longValue()
    }

    static public func getInstance(o: Any): BodyPartID {
    if (o instanceof BodyPartID)        {
            return (BodyPartID) {
        o
    }
    if (o != null)        {
            return new BodyPartID(ASN1Integer.getInstance(o)) {
    }
    return null
    }

    public func getID(): Int64 {
    return id
    }

    public func toASN1Primitive(): ASN1Primitive {
    return id
    }

}