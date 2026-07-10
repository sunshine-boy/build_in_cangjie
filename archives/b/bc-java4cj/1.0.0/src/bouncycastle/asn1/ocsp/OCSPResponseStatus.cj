// OCSPResponseStatus.cj — 自动翻译
// 源: org.bouncycastle.asn1.ocsp.OCSPResponseStatus
// 模块: bouncycastle::asn1::ocsp

use bouncycastle::asn1::ASN1Enumerated
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use std::math

class OCSPResponseStatus {

    static public func getInstance(obj: Any): OCSPResponseStatus {
    if (obj instanceof OCSPResponseStatus)        {
            return (OCSPResponseStatus) {
        obj
    }
    else if (obj != null)        {
            return new OCSPResponseStatus(ASN1Enumerated.getInstance(obj));
        }
    return null
    }

    public func getIntValue(): Int64 {
    return value.intValueExact()
    }

    public func getValue(): BigInt {
    return value.getValue()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return value
    }

}