// RDN.cj — 自动翻译
// 源: org.bouncycastle.asn1.x500.RDN
// 模块: bouncycastle::asn1::x500

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSet

class for {

    static public func getInstance(obj: Any): RDN {
    if (obj instanceof RDN)        {
            return (RDN) {
        obj
    }
    else if (obj != null)        {
            return new RDN(ASN1Set.getInstance(obj));
        }
    return null
    }

    public func isMultiValued(): Bool {
    return this.values.size > 1
    }

    public func size(): Int64 {
    return this.values.size
    }

    public func getFirst(): AttributeTypeAndValue {
    if (this.values.size == 0) {
        return null
    }
    return AttributeTypeAndValue.getInstance(this.values.getObjectAt(0))
    }

    public func getTypesAndValues(): Array<AttributeTypeAndValue> {
    let tmp: Array<AttributeTypeAndValue> = Array<AttributeTypeAndValue>(values.size)
    var i = 0
    while (i != tmp.size) {
        tmp[i] = AttributeTypeAndValue.getInstance(values.getObjectAt(i))
        i++
    }
    return tmp
    }

    public func toASN1Primitive(): ASN1Primitive {
    return values
    }

}