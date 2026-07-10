// ErrorBundle.cj — 自动翻译
// 源: org.bouncycastle.pkix.util.ErrorBundle
// 模块: bouncycastle::pkix::util

use std::collection
use std::io

class ErrorBundle {

    public func getSummary(loc: Locale, timezone: TimeZone): String {
    return getEntry(SUMMARY_ENTRY,loc,timezone)
    }

    public func getDetail(loc: Locale, timezone: TimeZone): String {
    return getEntry(DETAIL_ENTRY,loc,timezone)
    }

}