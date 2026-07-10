// CertReqMessages.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.CertReqMessages
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class CertReqMessages {

    static public func getInstance(o: Any): CertReqMessages {
    if (o instanceof CertReqMessages)        {
            return (CertReqMessages) {
        o
    }
    if (o != null)        {
            return new CertReqMessages(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func toCertReqMsgArray(): Array<CertReqMsg> {
    let result: Array<CertReqMsg> = Array<CertReqMsg>(content.size)
    var i = 0
    while (i != result.size) {
        result[i] = CertReqMsg.getInstance(content.getObjectAt(i))
        i++
    }
    return result
    }

    public func toASN1Primitive(): ASN1Primitive {
    return content
    }

}