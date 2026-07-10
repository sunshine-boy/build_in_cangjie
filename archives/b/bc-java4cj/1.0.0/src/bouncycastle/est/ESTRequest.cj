// ESTRequest.cj — 自动翻译
// 源: org.bouncycastle.est.ESTRequest
// 模块: bouncycastle::est

use std::io

class ESTRequest {

    public func getUrl(): String {
    return url
    }

    public func getData(): Array<Int8> {
    return data
    }

    public func getContentType(): String {
    return contentType
    }

    public func setContentType(ct: String) {
    this.contentType = ct
    }

    public func getEncoded(): Array<Int8> {
    let out: ByteArrayOutputStream = ByteArrayOutputStream()
    if (data != null) out.write(data) {
    }
    return out.toByteArray()
    }

}