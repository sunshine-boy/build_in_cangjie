// DateFormatter.cj — 自动翻译
// 源: org.bouncycastle.asn1.DateFormatter
// 模块: bouncycastle::asn1

use std::collection

class DateFormatter {

    static public func format2(v: Int64): String {
    if (v < 10) {
        return "0" + v
    }
    return Integer.toString(v)
    }

    static public func format2Year(v: Int64): String {
    if (v > 2000) {
        v = v - 2000
    }
    else        {
            v = v - 1900;
        }
    return format2(v)
    }

    static public func format3(v: Int64): String {
    if (v < 10) {
        return "00" + v
    }
    if (v < 100) {
        return "0" + v
    }
    return Integer.toString(v)
    }

    static public func format4Year(v: Int64): String {
    if (v < 10) {
        return "000" + v
    }
    if (v < 100) {
        return "00" + v
    }
    if (v < 1000) {
        return "0" + v
    }
    return Integer.toString(v)
    }

    static public func isNumber(input: Array<Int8>, off: Int64): Bool {
    let b: Int8 = input[off]
    return (b >= '0') && (b <= '9')
    }

    static public func isLocalTime(date: Array<Int8>): Bool {
    var i = date.size - 1
    while (i > date.size - 6) {
        if (date[i] == 'Z' || date[i] == '-' || date[i] == '+') {
            return false
        }
        i--
    }
    return true
    }

    static public func toInt2(input: Array<Int8>, off: Int64): Int64 {
    return (input[off] - '0') * 10 + (input[off + 1] - '0')
    }

    static public func toInt4(input: Array<Int8>, off: Int64): Int64 {
    return toInt2(input, off) * 100 + toInt2(input, off + 2)
    }

}