// MessageBundle.cj — 自动翻译
// 源: org.bouncycastle.i18n.MessageBundle
// 模块: bouncycastle::i18n

use std::collection
use std::io

class MessageBundle {

    public func getTitle(loc: Locale, timezone: TimeZone): String {
    return getEntry(TITLE_ENTRY,loc,timezone)
    }

}