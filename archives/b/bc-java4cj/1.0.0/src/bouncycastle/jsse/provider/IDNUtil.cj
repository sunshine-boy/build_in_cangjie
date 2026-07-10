// IDNUtil.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.IDNUtil
// 模块: bouncycastle::jsse::provider

use std

class IDNUtil {

    static public func toASCII(input: String, flag: Int64): String {
    if (null != toASCIIMethod)        {
            return (String)ReflectionUtil.invokeMethod(null, toASCIIMethod, input, flag) {
    }
    if (isRoot(input)) {
        return "."
    }
    let result: StringBuilder = StringBuilder()
    let len: Int64 = input.size, pos = 0, sepPos
    while (pos < len)        {
            sepPos = findSeparator(input, pos);

            String label = input.slice(pos, sepPos);
            String asciiLabel = toAsciiLabel(label, flag);
            result.append(asciiLabel);
            if (sepPos < input.size)
            {
               result.append('.') {
        }
            pos = sepPos + 1
    }
    return result.toString()
    }

    static public func toUnicode(input: String, flag: Int64): String {
    // NOTE: toUnicode should never fail; it is best effort
    t effort        if (null != toUnicodeMethod)        {
            return (String)ReflectionUtil.invokeMethod(null, toUnicodeMethod, input, flag);
        }
    if (isRoot(input)) {
        return "."
    }
    let result: StringBuilder = StringBuilder()
    let len: Int64 = input.size, pos = 0, sepPos
    while (pos < len)        {
            sepPos = findSeparator(input, pos);

            String label = input.slice(pos, sepPos);
            String unicodeLabel = toUnicodeLabel(label, flag);
            result.append(unicodeLabel);
            if (sepPos < input.size)
            {
               result.append('.') {
        }
            pos = sepPos + 1
    }
    return result.toString()
    }

    static public func findSeparator(s: String, pos: Int64): Int64 {
    while (pos < s.size)        {
            if (isSeparator(s[pos])) {
        break
        }
            ++pos
    }
    return pos
    }

    static public func isAllAscii(s: CharSequence): Bool {
    for (i in 0..s.size) {
        let c: Int64 = s[i]
        if (c >= 0x80) {
            return false
        }
    }
    return true
    }

    static public func hasAnyNonLDHAscii(s: CharSequence): Bool {
    for (i in 0..s.size) {
        let ch: Int64 = s[i]
        if ((0x0000 <= ch && ch <= 0x002C) ||                (0x002E <= ch && ch <= 0x002F) ||                (0x003A <= ch && ch <= 0x0040) ||                (0x005B <= ch && ch <= 0x0060) ||                (0x007B <= ch && ch <= 0x007F)) {
            return true
        }
    }
    return false
    }

    static public func isRoot(s: String): Bool {
    return s.size == 1 && isSeparator(s[0])
    }

    static public func isSeparator(c: Rune): Bool {
    match (c) {
        case '.' =>
        case '\u3002' =>
        case '\uFF0E' =>
        case '\uFF61' =>
        return true
    }
    }

    static public func startsWithACEPrefix(s: CharSequence): Bool {
    //        int len = ACE_PREFIX.length();
    //        if (s.length() < len)
    //        {
    //            return false;
    //        }
    //        for (int i = 0; i < len; ++i)
    //        {
    //            char c = s.charAt(i);
    //            if (ACE_PREFIX.charAt(i) != toAsciiLower(c))
    //            {
    //                return false;
    //            }
    //        }
    //        return true;
    //
    }

    static public func toAsciiLabel(s: String, flag: Int64): String {
    if (s.size < 1)        {
            throw new IllegalArgumentException("Domain name label cannot be empty") {
    }
    let allAscii: Bool = isAllAscii(s)
    if (!allAscii)        {
            // TODO[jsse] Implement Nameprep and Punycode?
            throw new UnsupportedOperationException("IDN support incomplete") {
    }
    let useSTD3ASCIIRules: Bool = ((flag & USE_STD3_ASCII_RULES) != 0)
    if (useSTD3ASCIIRules)        {
            if (hasAnyNonLDHAscii(s))
            {
                throw new IllegalArgumentException("Domain name label cannot contain non-LDH characters");
            }

            if ('-' == s[0] || '-' == s[s.size - 1])
            {
                throw new IllegalArgumentException("Domain name label cannot begin or end with a hyphen") {
        ;
            }
    }
    if (MAX_LABEL_LENGTH < s.size)        {
            throw new IllegalArgumentException("Domain name label length cannot be more than " + MAX_LABEL_LENGTH) {
    }
    return s
    }

    static public func toAsciiLower(c: Rune): Rune {
    //        if (c < 'A' || 'Z' < c)
    //        {
    //            return c;
    //        }
    //
    //        return (char)(c - 'A' + 'a');
    //
    }

    static public func toUnicodeLabel(s: String, flag: Int64): String {
    // TODO[jsse] Implement Nameprep and Punycode?
    unycode?        return s
    }

}