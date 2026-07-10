// GenTimeAccuracy.cj — 自动翻译
// 源: org.bouncycastle.tsp.GenTimeAccuracy
// 模块: bouncycastle::tsp

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::tsp::Accuracy

class GenTimeAccuracy {

    public func getSeconds(): Int64 {
    return getTimeComponent(accuracy.getSeconds())
    }

    public func getMillis(): Int64 {
    return getTimeComponent(accuracy.getMillis())
    }

    public func getMicros(): Int64 {
    return getTimeComponent(accuracy.getMicros())
    }

    public func getTimeComponent(time: ASN1Integer): Int64 {
    if (time != null)        {
            return time.intValueExact() {
    }
    return 0
    }

    public func toString(): String {
    // digits
    return getSeconds() + "." + format(getMillis()) + format(getMicros())
    }

    public func format(v: Int64): String {
    if (v < 10) {
        return "00" + v
    }
    if (v < 100) {
        return "0" + v
    }
    return Integer.toString(v)
    }

}