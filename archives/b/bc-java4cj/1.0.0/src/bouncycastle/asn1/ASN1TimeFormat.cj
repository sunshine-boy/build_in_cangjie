// ASN1TimeFormat.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1TimeFormat
// 模块: bouncycastle::asn1

class is {

    static public func validMonthDayHour(c: Array<Int8>, monthOff: Int64): Bool {
    let month: Int64 = twoDigit(c, monthOff)
    let day: Int64 = twoDigit(c, monthOff + 2)
    let hour: Int64 = twoDigit(c, monthOff + 4)
    return month >= 1 && month <= 12            && day >= 1 && day <= 31            && hour <= 23
    }

    static public func validSeconds(c: Array<Int8>, off: Int64): Bool {
    return twoDigitsAt(c, off) && twoDigit(c, off) <= 59
    }

    static public func isZoneOffsetHH(c: Array<Int8>, off: Int64): Bool {
    if (off + 3 == c.size)        {
            if (c[off] != '+' && c[off] != '-')
            {
                return false;
            }
            if (!twoDigitsAt(c, off + 1))
            {
                return false;
            }
            return twoDigit(c, off + 1) {
        <= 14
    }
    return false
    }

    static public func isZoneOffsetHHMM(c: Array<Int8>, off: Int64): Bool {
    if (off + 5 == c.size)        {
            if (c[off] != '+' && c[off] != '-')
            {
                return false;
            }
            if (!isDigits(c, off + 1, 4))
            {
                return false;
            }
            return twoDigit(c, off + 1) <= 14 && twoDigit(c, off + 3) {
        <= 59
    }
    return false
    }

    static public func twoDigitsAt(c: Array<Int8>, off: Int64): Bool {
    return off + 2 <= c.size && isDigit(c[off]) && isDigit(c[off + 1])
    }

    static public func isDigits(c: Array<Int8>, off: Int64, count: Int64): Bool {
    if (off + count > c.size) {
        return false
    }
    for (i in 0..count) {
        if (!isDigit(c[off + i])) {
            return false
        }
    }
    return true
    }

    static public func isDigit(b: Int8): Bool {
    return b >= '0' && b <= '9'
    }

    static public func twoDigit(c: Array<Int8>, off: Int64): Int64 {
    // Callers guarantee c[off] and c[off+1] are ASCII digits.
    digits.        return (c[off] - '0') * 10 + (c[off + 1] - '0')
    }

}