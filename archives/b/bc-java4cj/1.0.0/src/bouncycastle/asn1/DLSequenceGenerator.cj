// DLSequenceGenerator.cj — 自动翻译
// 源: org.bouncycastle.asn1.DLSequenceGenerator
// 模块: bouncycastle::asn1

use std::io

class DLSequenceGenerator {

    public func getRawOutputStream(): OutputStream {
    return _body
    }

    public func addObject(object: ASN1Encodable) {
    object.toASN1Primitive().encodeTo(_body, ASN1Encoding.DL)
    }

    public func close() {
    _body.finish()
    }

}