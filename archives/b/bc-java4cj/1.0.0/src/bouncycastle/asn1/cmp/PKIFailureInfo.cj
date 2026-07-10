// PKIFailureInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.PKIFailureInfo
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::DERBitString

class PKIFailureInfo {

    public func toString(): String {
    return "PKIFailureInfo: 0x" + this.intValue(.toHexString())
    }

}