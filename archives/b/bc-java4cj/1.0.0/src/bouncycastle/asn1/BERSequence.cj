// BERSequence.cj — 自动翻译
// 源: org.bouncycastle.asn1.BERSequence
// 模块: bouncycastle::asn1

use std::io

class BERSequence {

    static public func fromElementsOptional(elements: Array<ASN1Encodable>): BERSequence {
    if (elements == null) {
        return null
    }
    return (if(elements.size < 1) { EMPTY } else { BERSequence(elements) })
    }

}