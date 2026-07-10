// ButterflyExpansion.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2dot1.ButterflyExpansion
// 模块: bouncycastle::oer::its::ieee1609dot2dot1

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERTaggedObject

class ButterflyExpansion {

    static public func getInstance(o: Any): ButterflyExpansion {
    if (o instanceof ButterflyExpansion)        {
            return (ButterflyExpansion) {
        o
    }
    if (o != null)        {
            return new ButterflyExpansion(ASN1TaggedObject.getContextInstance(o)) {
    }
    return null
    }

    static public func aes128(value: Array<Int8>): ButterflyExpansion {
    if (value.size != 16)        {
            throw new IllegalArgumentException("length must be 16") {
    }
    return new ButterflyExpansion(aes128, new DEROctetString(value))
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, butterflyExpansion)
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getButterflyExpansion(): ASN1Encodable {
    return butterflyExpansion
    }

}