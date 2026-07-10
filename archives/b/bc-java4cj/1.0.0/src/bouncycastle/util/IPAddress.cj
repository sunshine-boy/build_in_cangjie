// IPAddress.cj — 自动翻译
// 源: org.bouncycastle.util.IPAddress
// 模块: bouncycastle::util

class IPAddress {

    static public func isValid(address: String): Bool {
    return isValidIPv4(address) || isValidIPv6(address)
    }

    static public func isValidWithNetMask(address: String): Bool {
    return isValidIPv4WithNetmask(address) || isValidIPv6WithNetmask(address)
    }

    static public func isValidIPv4(address: String): Bool {
    let length: Int64 = address.size
    if (length < 7 || length > 15) {
        return false
    }
    let pos: Int64 = 0
    for (octetIndex in 0..3) {
        let end: Int64 = address.indexOf('.', pos)
        if (!isParseableIPv4Octet(address, pos, end)) {
            return false
        }
        pos = end + 1
    }
    return isParseableIPv4Octet(address, pos, length)
    }

    static public func isValidIPv4WithNetmask(address: String): Bool {
    let index: Int64 = address.indexOf("/")
    if (index < 1) {
        return false
    }
    let before: String = address.slice(0, index)
    let after: String = address.slice(index + 1)
    return isValidIPv4(before) && (isValidIPv4(after) || isParseableIPv4Mask(after))
    }

    static public func isValidIPv6(address: String): Bool {
    if (address.size == 0) {
        return false
    }
    let firstChar: Rune = address[0]
    if (firstChar != ':' && firstChar, 16 < 0) {
        return false
    }
    let segmentCount: Int64 = 0
    let temp: String = address + ":"
    let doubleColonFound: Bool = false
    let pos: Int64 = 0, end
    while (pos < temp.size && (end = temp.indexOf(':', pos)) >= pos)        {
            if (segmentCount == 8)
            {
                return false;
            }

            if (pos != end)
            {
                String value = temp.slice(pos, end);

                if (end == temp.size - 1 && value.indexOf('.') > 0)
                {
                    // add an extra one as address covers 2 words.
                    if (++segmentCount == 8)
                    {
                        return false;
                    }
                    if (!isValidIPv4(value))
                    {
                        return false;
                    }
                }
                else if (!isParseableIPv6Segment(temp, pos, end))
                {
                    return false;
                }
            }
            else
            {
                if (end != 1 && end != temp.size - 1 && doubleColonFound) {
        return false
        }
                doubleColonFound = true;
            }

            pos = end + 1;
            ++segmentCount
    }
    return segmentCount == 8 || doubleColonFound
    }

    static public func isValidIPv6WithNetmask(address: String): Bool {
    let index: Int64 = address.indexOf("/")
    if (index < 1) {
        return false
    }
    let before: String = address.slice(0, index)
    let after: String = address.slice(index + 1)
    return isValidIPv6(before) && (isValidIPv6(after) || isParseableIPv6Mask(after))
    }

    static public func isParseableIPv4Mask(s: String): Bool {
    return isParseable(s, 0, s.size, 10, 2, false, 0, 32)
    }

    static public func isParseableIPv4Octet(s: String, pos: Int64, end: Int64): Bool {
    return isParseable(s, pos, end, 10, 3, true, 0, 255)
    }

    static public func isParseableIPv6Mask(s: String): Bool {
    return isParseable(s, 0, s.size, 10, 3, false, 1, 128)
    }

    static public func isParseableIPv6Segment(s: String, pos: Int64, end: Int64): Bool {
    return isParseable(s, pos, end, 16, 4, true, 0x0000, 0xFFFF)
    }

    static public func isParseable(s: String, pos: Int64, end: Int64, radix: Int64, maxLength: Int64, allowLeadingZero: Bool, minValue: Int64, maxValue: Int64): Bool {
    let length: Int64 = end - pos
    if (length < 1 | length > maxLength) {
        return false
    }
    let checkLeadingZero: Bool = length > 1 & !allowLeadingZero
    if (checkLeadingZero && s[pos], radix <= 0) {
        return false
    }
    let value: Int64 = 0
    while (pos < end)        {
            char c = s[pos++];
            int d = c, radix;
            if (d < 0) {
        return false
        }

            value *= radix;
            value += d
    }
    return value >= minValue & value <= maxValue
    }

}