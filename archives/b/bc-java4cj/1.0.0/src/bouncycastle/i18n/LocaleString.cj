// LocaleString.cj — 自动翻译
// 源: org.bouncycastle.i18n.LocaleString
// 模块: bouncycastle::i18n

use std::collection
use std::io

class LocaleString {

    public func getLocaleString(locale: Locale): String {
    return this.getEntry(null, locale, null)
    }

}