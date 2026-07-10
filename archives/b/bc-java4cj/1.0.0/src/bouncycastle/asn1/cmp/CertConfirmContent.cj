// CertConfirmContent.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.CertConfirmContent
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence

class CertConfirmContent {

    static public func getInstance(o: Any): CertConfirmContent {
    if (o instanceof CertConfirmContent)        {
            return (CertConfirmContent) {
        o
    }
    if (o != null)        {
            return new CertConfirmContent(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func toCertStatusArray(): Array<CertStatus> {
    let result: Array<CertStatus> = Array<CertStatus>(content.size)
    var i = 0
    while (i != result.size) {
        result[i] = CertStatus.getInstance(content.getObjectAt(i))
        i++
    }
    return result
    }

    public func toASN1Primitive(): ASN1Primitive {
    return content
    }

}