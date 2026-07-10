// DERDump.cj — 自动翻译
// 源: org.bouncycastle.asn1.util.DERDump
// 模块: bouncycastle::asn1::util

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Primitive

class DERDump {

    static public func dumpAsString(obj: ASN1Primitive): String {
    let buf: StringBuilder = StringBuilder()
    _dumpAsString("", false, obj, buf)
    return buf.toString()
    }

}