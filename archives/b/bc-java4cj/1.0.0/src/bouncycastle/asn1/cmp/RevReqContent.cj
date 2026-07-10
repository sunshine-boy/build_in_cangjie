// RevReqContent.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.RevReqContent
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class RevReqContent {

    static public func getInstance(o: Any): RevReqContent {
    if (o instanceof RevReqContent)        {
            return (RevReqContent) {
        o
    }
    if (o != null)        {
            return new RevReqContent(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func toRevDetailsArray(): Array<RevDetails> {
    let result: Array<RevDetails> = Array<RevDetails>(content.size)
    var i = 0
    while (i != result.size) {
        result[i] = RevDetails.getInstance(content.getObjectAt(i))
        i++
    }
    return result
    }

    public func toASN1Primitive(): ASN1Primitive {
    return content
    }

}