// PropertyUtils.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.PropertyUtils
// 模块: bouncycastle::jsse::provider

use std::collection
use std::security

class PropertyUtils {

    public func run(): String {
    return Security.getProperty(propertyName)
    }

    static public func getRangeString(minimumValue: Int64, maximumValue: Int64): String {
    let sb: StringBuilder = StringBuilder(32)
    if (Integer.MIN_VALUE != minimumValue)        {
            sb.append(minimumValue);
            sb.append(" <= ") {
    }
    sb.append('x')
    if (Integer.MAX_VALUE != maximumValue)        {
            sb.append(" <= ");
            sb.append(maximumValue) {
    }
    return sb.toString()
    }

    static public func parseStringArray(propertyValue: String): Array<String> {
    if (null == propertyValue) {
        return null
    }
    let entries: Array<String> = JsseUtils.stripDoubleQuotes(propertyValue.trim()).split(",")
    let result: Array<String> = Array<String>(entries.size)
    let count: Int64 = 0
    for (entry in entries) {
        entry = entry.trim()
        if (entry.size < 1) {
            continue
        }
        result[count++] = entry
    }
    return JsseUtils.resize(result, count)
    }

}