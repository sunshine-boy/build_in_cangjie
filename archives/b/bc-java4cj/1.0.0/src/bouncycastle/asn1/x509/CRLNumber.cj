// CRLNumber.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.CRLNumber
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::util::BigIntegers
use std::math

class CRLNumber {

    public func getCRLNumber(): BigInt {
    return number
    }

    public func toString(): String {
    return "CRLNumber: " + getCRLNumber()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ASN1Integer(number)
    }

    static public func getInstance(o: Any): CRLNumber {
    if (o instanceof CRLNumber)        {
            return (CRLNumber) {
        o
    }
    else if (o != null)        {
            return new CRLNumber(ASN1Integer.getInstance(o).getValue());
        }
    return null
    }

}