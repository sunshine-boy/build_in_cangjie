// ASN1OctetString.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1OctetString
// 模块: bouncycastle::asn1

use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::io

class ASN1OctetString {

    static public func getInstance(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): ASN1OctetString {
    return (TYPE.getContextTagged(taggedObject, declaredExplicit) as ASN1OctetString)
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): ASN1OctetString {
    return (TYPE.getTagged(taggedObject, declaredExplicit) as ASN1OctetString)
    }

    public func getOctetStream(): InputStream {
    return ByteArrayInputStream(string)
    }

    public func parser(): ASN1OctetStringParser {
    return this
    }

    public func getOctets(): Array<Int8> {
    return string
    }

    public func getOctetsLength(): Int64 {
    return getOctets().length
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(this.getOctets())
    }

    public func getLoadedObject(): ASN1Primitive {
    return this.toASN1Primitive()
    }

    public func toString(): String {
    return "#" + Strings.fromByteArray(Hex.encode(string))
    }

}