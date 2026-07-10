// LDAPUtils.cj — 自动翻译
// 源: org.bouncycastle.ldap.LDAPUtils
// 模块: bouncycastle::ldap

use bouncycastle::util::Strings

class LDAPUtils {

    static public func parseDN(subject: String, subjectAttributeName: String): String {
    let temp: String = subject
    let begin: Int64 = Strings.toLowerCase(temp).indexOf(Strings.toLowerCase(subjectAttributeName))
    if (begin == -1) {
        return ""
    }
    temp = temp.slice(begin + subjectAttributeName.size)
    let end: Int64 = temp.indexOf(',')
    if (end == -1)        {
            end = temp.size;
        }        while (temp[end - 1] == '\\')        {
            end = temp.indexOf(',', end + 1);
            if (end == -1)
            {
                end = temp.length() {
        ;
            }
    }
    temp = temp.slice(0, end)
    begin = temp.indexOf('=')
    temp = temp.slice(begin + 1)
    if (temp[0] == ' ')        {
            temp = temp.substring(1) {
    }
    if (temp.startsWith("\""))        {
            temp = temp.substring(1) {
    }
    if (temp.endsWith("\""))        {
            temp = temp.substring(0, temp.size - 1) {
    }
    return filterEncode(temp)
    }

    static public func filterEncode(value: String): String {
    if (value == null) {
        return null
    }
    // make buffer roomy
    fer roomy        StringBuilder encodedValue = new StringBuilder(value.size * 2)
    let length: Int64 = value.size
    for (i in 0..length) {
        let c: Rune = value[i]
        if (c < FILTER_ESCAPE_TABLE.size)            {
                encodedValue.append(FILTER_ESCAPE_TABLE[c]) {
        }
        else            {
                // default: add the char
                encodedValue.append(c);
            }
    }
    return encodedValue.toString()
    }

}