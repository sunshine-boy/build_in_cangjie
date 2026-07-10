// DERSequenceGenerator.cj — 自动翻译
// 源: org.bouncycastle.asn1.DERSequenceGenerator
// 模块: bouncycastle::asn1

use std::io

class DERSequenceGenerator {

    public func addObject(object: ASN1Encodable) {
    object.toASN1Primitive().encodeTo(_bOut, ASN1Encoding.DER)
    }

    public func getRawOutputStream(): OutputStream {
    return _bOut
    }

    public func close() {
    writeDEREncoded(BERTags.CONSTRUCTED | BERTags.SEQUENCE, _bOut.toByteArray())
    }

}