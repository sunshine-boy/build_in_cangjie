// DLOctetStringGenerator.cj — 自动翻译
// 源: org.bouncycastle.asn1.DLOctetStringGenerator
// 模块: bouncycastle::asn1

use std::io

class DLOctetStringGenerator {

    public func getOctetOutputStream(): OutputStream {
    return _octets
    }

    public func close() {
    _octets.finish()
    }

}