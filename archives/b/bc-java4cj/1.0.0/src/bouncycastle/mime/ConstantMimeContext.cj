// ConstantMimeContext.cj — 自动翻译
// 源: org.bouncycastle.mime.ConstantMimeContext
// 模块: bouncycastle::mime

use std::io

class ConstantMimeContext {

    public func applyContext(headers: Headers, contentStream: InputStream): InputStream {
    return contentStream
    }

    public func createContext(partNo: Int64): MimeContext {
    return this
    }

}