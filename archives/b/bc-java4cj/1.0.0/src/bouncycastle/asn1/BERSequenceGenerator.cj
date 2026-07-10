// BERSequenceGenerator.cj — 自动翻译
// 源: org.bouncycastle.asn1.BERSequenceGenerator
// 模块: bouncycastle::asn1

use std::io

class BERSequenceGenerator {

    public func addObject(object: ASN1Encodable) {
    object.toASN1Primitive().encodeTo(_out)
    }

    public func close() {
    writeBEREnd()
    }

}