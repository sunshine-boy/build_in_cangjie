// PemObject.cj — 自动翻译
// 源: org.bouncycastle.util.io.pem.PemObject
// 模块: bouncycastle::util::io::pem

use std::collection

class PemObject {

    public func getType(): String {
    return type
    }

    public func getHeaders(): Array {
    return headers
    }

    public func getContent(): Array<Int8> {
    return content
    }

    public func generate(): PemObject {
    return this
    }

}