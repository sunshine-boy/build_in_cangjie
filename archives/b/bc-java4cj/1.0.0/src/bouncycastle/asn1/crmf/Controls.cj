// Controls.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.Controls
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class Controls {

    static public func getInstance(o: Any): Controls {
    if (o instanceof Controls)        {
            return (Controls) {
        o
    }
    if (o != null)        {
            return new Controls(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func toAttributeTypeAndValueArray(): Array<AttributeTypeAndValue> {
    let result: Array<AttributeTypeAndValue> = Array<AttributeTypeAndValue>(content.size)
    var i = 0
    while (i != result.size) {
        result[i] = AttributeTypeAndValue.getInstance(content.getObjectAt(i))
        i++
    }
    return result
    }

    public func toASN1Primitive(): ASN1Primitive {
    return content
    }

}