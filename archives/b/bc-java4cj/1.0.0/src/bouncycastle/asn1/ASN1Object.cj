// ASN1Object.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1Object
// 模块: bouncycastle::asn1

use bouncycastle::util::Encodable
use std::io

class for {

    public func encodeTo(output: OutputStream) {
    toASN1Primitive().encodeTo(output)
    }

    public func getEncoded(): Array<Int8> {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    toASN1Primitive().encodeTo(bOut)
    return bOut.toByteArray()
    }

    public func hashCode(): Int64 {
    return this.toASN1Primitive().hashCode()
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (!(o instanceof ASN1Encodable)) {
        return false
    }
    let other: ASN1Encodable = (o as ASN1Encodable)
    return this.toASN1Primitive().equals(other.toASN1Primitive())
    }

    static public func hasEncodedTagValue(obj: Any, tagValue: Int64): Bool {
    return (obj instanceof byte[]) && ((byte[])obj)[0] == tagValue
    }

}