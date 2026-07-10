// OERDecoder.cj — 自动翻译
// 源: org.bouncycastle.oer.OERDecoder
// 模块: bouncycastle::oer

use bouncycastle::asn1::ASN1Encodable
use std::io

class OERDecoder {

    static public func decode(src: Array<Int8>, e: Element): ASN1Encodable {
    return decode(new ByteArrayInputStream(src), e)
    }

}