// TextBundle.cj — 自动翻译
// 源: org.bouncycastle.pkix.util.TextBundle
// 模块: bouncycastle::pkix::util

use std::collection
use std::io

class TextBundle {

    public func getText(loc: Locale, timezone: TimeZone): String {
    return getEntry(TEXT_ENTRY,loc,timezone)
    }

}