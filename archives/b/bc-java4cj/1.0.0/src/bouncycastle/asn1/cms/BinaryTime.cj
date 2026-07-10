// BinaryTime.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.BinaryTime
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use std::collection

class BinaryTime {

    static public func getInstance(obj: Any): BinaryTime {
    if (obj instanceof BinaryTime)        {
            return (BinaryTime) {
        obj
    }
    if (obj != null)        {
            return new BinaryTime(ASN1Integer.getInstance(obj)) {
    }
    return null
    }

    public func getTime(): ASN1Integer {
    return time
    }

    public func toDate(): Date {
    try        {
            long seconds = time.longValueExact();
            if (seconds <= Long.MAX_VALUE / 1000L)
            {
                return new Date(seconds * 1000L);
            }
        }
    catch (ArithmeticException e)        {
        }
    throw ArithmeticException("BinaryTime out of Date range")
    }

    public func toASN1Primitive(): ASN1Primitive {
    return time
    }

}