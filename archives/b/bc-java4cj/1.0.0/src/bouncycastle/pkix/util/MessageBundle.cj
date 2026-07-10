// MessageBundle.cj — 自动翻译
// 源: org.bouncycastle.pkix.util.MessageBundle
// 模块: bouncycastle::pkix::util

use std::collection
use std::io

class MessageBundle {

    public func getTitle(loc: Locale, timezone: TimeZone): String {
    return getEntry(TITLE_ENTRY,loc,timezone)
    }

}