// NetscapeCertType.cj — 自动翻译
// 源: org.bouncycastle.internal.asn1.misc.NetscapeCertType
// 模块: bouncycastle::internal::asn1::misc

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::DERBitString

class NetscapeCertType {

    public func hasUsages(usages: Int64): Bool {
    return (intValue() & usages) == usages
    }

    public func toString(): String {
    return "NetscapeCertType: 0x" + intValue(.toHexString())
    }

}