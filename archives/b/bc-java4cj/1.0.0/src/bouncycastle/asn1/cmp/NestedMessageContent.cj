// NestedMessageContent.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.NestedMessageContent
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Sequence

class NestedMessageContent {

    static public func getInstance(o: Any): PKIMessages {
    if (o instanceof NestedMessageContent)        {
            return (NestedMessageContent) {
        o
    }
    if (o != null)        {
            return new NestedMessageContent(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

}