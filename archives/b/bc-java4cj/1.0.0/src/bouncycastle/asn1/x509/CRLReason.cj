// CRLReason.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.CRLReason
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Enumerated
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::util::Integers
use std::collection
use std::math

class CRLReason {

    static public func getInstance(o: Any): CRLReason {
    if (o instanceof CRLReason)        {
            return (CRLReason) {
        o
    }
    else if (o != null)        {
            return lookup(ASN1Enumerated.getInstance(o).intValueExact());
        }
    return null
    }

    public func toString(): String {
    var str: String
    let reason: Int64 = getValue().intValue()
    if (reason < 0 || reason > 10) {
        str = "invalid"
    }
    else        {
            str = reasonString[reason];
        }
    return "CRLReason: " + str
    }

    public func getValue(): BigInt {
    return value.getValue()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return value
    }

    static public func lookup(value: Int64): CRLReason {
    let idx: Int64 = value
    if (!table.containsKey(idx))        {
            table.put(idx, new CRLReason(value)) {
    }
    return (table[idx] as CRLReason)
    }

}