// POPODecKeyChallContent.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.POPODecKeyChallContent
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class POPODecKeyChallContent {

    static public func getInstance(o: Any): POPODecKeyChallContent {
    if (o instanceof POPODecKeyChallContent)        {
            return (POPODecKeyChallContent) {
        o
    }
    if (o != null)        {
            return new POPODecKeyChallContent(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func toChallengeArray(): Array<Challenge> {
    let result: Array<Challenge> = Array<Challenge>(content.size)
    var i = 0
    while (i != result.size) {
        result[i] = Challenge.getInstance(content.getObjectAt(i))
        i++
    }
    return result
    }

    public func toASN1Primitive(): ASN1Primitive {
    return content
    }

}