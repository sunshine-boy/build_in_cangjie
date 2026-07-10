// GenMsgContent.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.GenMsgContent
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class GenMsgContent {

    static public func getInstance(o: Any): GenMsgContent {
    if (o instanceof GenMsgContent)        {
            return (GenMsgContent) {
        o
    }
    if (o != null)        {
            return new GenMsgContent(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func toInfoTypeAndValueArray(): Array<InfoTypeAndValue> {
    let result: Array<InfoTypeAndValue> = Array<InfoTypeAndValue>(content.size)
    var i = 0
    while (i != result.size) {
        result[i] = InfoTypeAndValue.getInstance(content.getObjectAt(i))
        i++
    }
    return result
    }

    public func toASN1Primitive(): ASN1Primitive {
    return content
    }

}