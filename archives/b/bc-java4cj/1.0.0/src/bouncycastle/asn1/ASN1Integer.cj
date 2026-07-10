// ASN1Integer.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1Integer
// 模块: bouncycastle::asn1

use std::math

class ASN1Integer {

    public func getValue(): BigInt {
    return value
    }

    public func getEncoded(): Array<Int8> {
    return bytes
    }

    static public func getInstance(obj: Any): ASN1Integer {
    if (obj instanceof ASN1Integer) return (ASN1Integer) {
        obj
    }
    if (obj instanceof byte[]) return new ASN1Integer(BigInt((byte[]) obj)) {
    }
    throw Error("unknown object")
    }

    public func hashCode(): Int64 {
    return value.hash()
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (!(o instanceof ASN1Integer)) {
        return false
    }
    return value == ((ASN1Integer o).value)
    }

}