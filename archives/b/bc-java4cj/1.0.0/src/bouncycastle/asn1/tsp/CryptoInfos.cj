// CryptoInfos.cj — 自动翻译
// 源: org.bouncycastle.asn1.tsp.CryptoInfos
// 模块: bouncycastle::asn1::tsp

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::cms::Attribute

class CryptoInfos {

    static public func getInstance(obj: final Object): CryptoInfos {
    if (obj instanceof CryptoInfos)        {
            return (CryptoInfos) {
        obj
    }
    else if (obj != null)        {
            return new CryptoInfos(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getAttributes(): Array<Attribute> {
    let rv: Array<Attribute> = Array<Attribute>(attributes.size)
    var i = 0
    while (i != rv.size) {
        rv[i] = Attribute.getInstance(attributes.getObjectAt(i))
        i++
    }
    return rv
    }

    public func toASN1Primitive(): ASN1Primitive {
    return attributes
    }

}