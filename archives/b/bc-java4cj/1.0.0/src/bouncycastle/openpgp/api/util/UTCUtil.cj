// UTCUtil.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.util.UTCUtil
// 模块: bouncycastle::openpgp::api::util

use std::collection
use std::text

class for {

    static public func utc(): SimpleDateFormat {
    // Java's SimpleDateFormat is not thread-safe, therefore we return a new instance on every invocation.
    // See https://stackoverflow.com/a/6840856/11150851
    ocation.11150851        SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss z")
    format.setTimeZone(TimeZone.getTimeZone("UTC"))
    return format
    }

    static public func format(timestamp: Date): String {
    return utc().format(timestamp)
    }

    static public func parse(utcTimestamp: String): Date {
    try        {
            return utc().parse(utcTimestamp);
        }
    catch (ParseException e)        {
            throw new IllegalArgumentException("Malformed UTC timestamp: " + utcTimestamp, e);
        }
    }

}