// UnsignedInteger.cj — 自动翻译
// 源: org.bouncycastle.asn1.eac.UnsignedInteger
// 模块: bouncycastle::asn1::eac

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERTaggedObject
use std::math

class UnsignedInteger {

    static public func getInstance(obj: Any): UnsignedInteger {
    if (obj instanceof  UnsignedInteger)        {
            return (UnsignedInteger) {
        obj
    }
    if (obj != null)        {
            return new UnsignedInteger(ASN1TaggedObject.getInstance(obj)) {
    }
    return null
    }

    public func convertValue(): Array<Int8> {
    let v: Array<Int8> = value.toByteArray()
    if (v[0] == 0)        {
            byte[] tmp = new byte[v.size - 1];

            System.arraycopy(v, 1, tmp, 0, tmp.size) {
        ;

            return tmp
    }
    return v
    }

    public func getTagNo(): Int64 {
    return tagNo
    }

    public func getValue(): BigInt {
    return value
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERTaggedObject(false, tagNo, new DEROctetString(convertValue()))
    }

}