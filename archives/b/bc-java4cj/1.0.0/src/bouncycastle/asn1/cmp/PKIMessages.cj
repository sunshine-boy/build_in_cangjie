// PKIMessages.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.PKIMessages
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class PKIMessages {

    static public func getInstance(o: Any): PKIMessages {
    if (o instanceof PKIMessages)        {
            return (PKIMessages) {
        o
    }
    if (o != null)        {
            return new PKIMessages(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func toPKIMessageArray(): Array<PKIMessage> {
    let result: Array<PKIMessage> = Array<PKIMessage>(content.size)
    var i = 0
    while (i != result.size) {
        result[i] = PKIMessage.getInstance(content.getObjectAt(i))
        i++
    }
    return result
    }

    public func toASN1Primitive(): ASN1Primitive {
    return content
    }

}