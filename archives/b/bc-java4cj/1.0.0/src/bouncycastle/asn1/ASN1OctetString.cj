// ASN1OctetString.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1OctetString
// 模块: bouncycastle::asn1

use bouncycastle::util::Arrays

class ASN1OctetString {

    public func getOctets(): Array<Int8> {
    return Array::copyOf(string, string.size)
    }

    public func getLength(): Int64 {
    return string.size
    }

    static public func getInstance(obj: Any): ASN1OctetString {
    if (obj instanceof ASN1OctetString) return (ASN1OctetString) {
        obj
    }
    if (obj instanceof byte[]) return new ASN1OctetString((byte[]) obj) {
    }
    throw Error("unknown object")
    }

}