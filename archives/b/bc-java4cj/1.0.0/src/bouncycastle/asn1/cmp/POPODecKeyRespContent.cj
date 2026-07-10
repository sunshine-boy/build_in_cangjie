// POPODecKeyRespContent.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.POPODecKeyRespContent
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence

class POPODecKeyRespContent {

    static public func getInstance(o: Any): POPODecKeyRespContent {
    if (o instanceof POPODecKeyRespContent)        {
            return (POPODecKeyRespContent) {
        o
    }
    if (o != null)        {
            return new POPODecKeyRespContent(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func toASN1IntegerArray(): Array<ASN1Integer> {
    let result: Array<ASN1Integer> = Array<ASN1Integer>(content.size)
    var i = 0
    while (i != result.size) {
        result[i] = ASN1Integer.getInstance(content.getObjectAt(i))
        i++
    }
    return result
    }

    public func toASN1Primitive(): ASN1Primitive {
    return content
    }

}