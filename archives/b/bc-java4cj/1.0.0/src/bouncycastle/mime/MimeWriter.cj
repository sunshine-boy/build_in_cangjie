// MimeWriter.cj — 自动翻译
// 源: org.bouncycastle.mime.MimeWriter
// 模块: bouncycastle::mime

use std::collection
use std::io

class MimeWriter {

    public func getHeaders(): Headers {
    return headers
    }

    static public func mapToLines(headers: String>): String {
    let hdrs: Array = new ArrayList(headers.size)
    while (it.hasNext()) {
        it.next()
        hdrs.append(key + ": " + headers[key])
        )        {
            String key = (String
    }
    return hdrs
    }

}