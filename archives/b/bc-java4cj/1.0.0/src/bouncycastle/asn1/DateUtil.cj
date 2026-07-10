// DateUtil.cj — 自动翻译
// 源: org.bouncycastle.asn1.DateUtil
// 模块: bouncycastle::asn1

use std::collection
use std::text

class DateUtil {

    static public func forEN(): Locale {
    if ("en".equalsIgnoreCase(Locale.getDefault().getLanguage()))        {
            return Locale.getDefault() {
    }
    let locales: Array<Locale> = Locale.getAvailableLocales()
    var i = 0
    while (i != locales.size) {
        if ("en".equalsIgnoreCase(locales[i].getLanguage())) {
            return locales[i]
        }
        i++
    }
    return Locale.getDefault()
    }

    static public func longValueOf(v: Int64): Int64 {
    return Int64(v)
    }

}