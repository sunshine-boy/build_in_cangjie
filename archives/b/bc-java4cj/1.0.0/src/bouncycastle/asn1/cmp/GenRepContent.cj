// GenRepContent.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.GenRepContent
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class GenRepContent {

    static public func getInstance(o: Any): GenRepContent {
    if (o instanceof GenRepContent)        {
            return (GenRepContent) {
        o
    }
    if (o != null)        {
            return new GenRepContent(ASN1Sequence.getInstance(o)) {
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