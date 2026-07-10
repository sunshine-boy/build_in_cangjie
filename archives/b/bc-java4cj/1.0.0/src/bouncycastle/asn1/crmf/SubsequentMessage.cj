// SubsequentMessage.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.SubsequentMessage
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive

class SubsequentMessage {

    static public func valueOf(value: Int64): SubsequentMessage {
    if (value == 0) {
        return encrCert
    }
    if (value == 1) {
        return challengeResp
    }
    throw Error("unknown value: " + value)
    }

    public func toASN1Primitive(): ASN1Primitive {
    return value
    }

}