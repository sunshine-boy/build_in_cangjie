// LocaleString.cj — 自动翻译
// 源: org.bouncycastle.pkix.util.LocaleString
// 模块: bouncycastle::pkix::util

use std::collection
use std::io

class LocaleString {

    public func getLocaleString(locale: Locale): String {
    return this.getEntry(null, locale, null)
    }

}