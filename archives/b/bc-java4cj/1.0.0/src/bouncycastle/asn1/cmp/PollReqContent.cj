// PollReqContent.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.PollReqContent
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::math

class PollReqContent {

    static public func getInstance(o: Any): PollReqContent {
    if (o instanceof PollReqContent)        {
            return (PollReqContent) {
        o
    }
    if (o != null)        {
            return new PollReqContent(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    static public func sequenceToASN1IntegerArray(seq: ASN1Sequence): Array<ASN1Integer> {
    let result: Array<ASN1Integer> = Array<ASN1Integer>(seq.size)
    var i = 0
    while (i != result.size) {
        result[i] = ASN1Integer.getInstance(seq.getObjectAt(i))
        i++
    }
    return result
    }

    static public func intsToSequence(ids: Array<ASN1Integer>): Array<DERSequence> {
    let result: Array<DERSequence> = Array<DERSequence>(ids.size)
    var i = 0
    while (i != result.size) {
        result[i] = new DERSequence(ids[i])
        i++
    }
    return result
    }

    static public func intsToASN1(ids: Array<BigInt>): Array<ASN1Integer> {
    let result: Array<ASN1Integer> = Array<ASN1Integer>(ids.size)
    var i = 0
    while (i != result.size) {
        result[i] = new ASN1Integer(ids[i])
        i++
    }
    return result
    }

    public func getCertReqIdValues(): Array<BigInt> {
    let result: Array<BigInt> = Array<BigInt>(content.size)
    var i = 0
    while (i != result.size) {
        result[i] = ASN1Integer.getInstance(                ASN1Sequence.getInstance(content.getObjectAt(i)).getObjectAt(0)).getValue()
        i++
    }
    return result
    }

    public func toASN1Primitive(): ASN1Primitive {
    return content
    }

}